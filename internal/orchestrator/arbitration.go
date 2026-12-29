package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"time"

	"singbox-watchdog/internal/clientmeta"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/control"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/journal"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/routediag"
)

// Active route arbitration (B49 / docs/dev/PLAN.DNS-AGGRESSIVE.md).
//
// When a competing adapter hijacks the IPv4/IPv6 default route from sing-box
// mid-session, the ownership monitor already emits a WARN. With
// supervisor.route_arbitration == "active" the watchdog also ACTS, escalating
// by streak and competitor taxonomy:
//
//   proxy-self-tun competitor (karing/v2rayn/hiddify/throne/happ — backend via
//   SOCKS, its TUN must NOT own default):
//     streak 2 (~20s) → boost sing-box TUN metric to 1
//     streak 4 (~40s) → Disable the rogue TUN (restored on shutdown / switch)
//
//   unknown owner, no client matched (Wi-Fi / Ethernet): the storm case —
//   sing-box's split-/1 routes vanished while its TUN is still up, so the
//   physical NIC's /0 wins. A metric boost cannot recreate missing routes;
//   a sing-box restart re-asserts them:
//     streak 3 (~30s) → enqueue CmdRestart. One attempt per conflict
//     episode (stage-gated) + 5-min rate limit across episodes, and only
//     while the sing-box TUN is present in the same snapshot (absent TUN =
//     sing-box is down on purpose — nothing to re-assert) and some adapter
//     actually holds a default route (no holder = nothing to reclaim from).
//
//   no internet uplink: arbitration pauses (B160). Nobody holds the default
//   route then, and restarting sing-box cannot bring one back — it only tears
//   the tunnels down again every few minutes for as long as the outage lasts.
//   Offline ticks neither act nor count toward a streak.
//
//   full third-party VPN (client matched, OpenVPN/AnyConnect/Tailscale):
//     never disabled and never restarted over — that is the user's
//     deliberate channel. Only WARN, unless
//     supervisor.auto_stop_on_route_conflict is set, in which case
//     streak 2 (~20s) → stop sing-box (capitulation).
//
// Default mode is "passive" (warn-only, zero OS mutation) per the post-B16
// auto-recovery safety principle — active is opt-in.

const (
	arbStreakBoost   = 2 // ~20s at ownershipCheckInterval=10s
	arbStreakDisable = 4 // ~40s
	arbStreakStop    = 2 // ~20s (full-VPN, opt-in)
	arbStreakRestart = 3 // ~30s (unknown owner → re-assert routes)

	// arbRestartMinInterval rate-limits restarts ACROSS conflict episodes
	// (guards-recovery state-machine rule). Within one episode the
	// stage-gate already allows a single attempt. Deliberately not reset
	// by resetArbitration — recovery events must not clear their own rate
	// limit (B16 pre-condition 4).
	arbRestartMinInterval = 5 * time.Minute
)

type arbiterAction int

const (
	arbNone arbiterAction = iota
	arbBoost
	arbDisable
	arbStop
	arbRestart
)

type arbiterTactic struct {
	action arbiterAction
	target string // competing adapter alias (disable) or sing-box TUN alias (boost)
	client string
	tier   int
	reason string
}

// Test seams. Production wires the real OS-mutating control calls; tests set
// these to capture intent without touching adapters/metrics.
var (
	arbiterBoostMetricFn = control.SetInterfaceMetric
	arbiterDisableFn     = control.DisableAdapterByAlias
	arbiterEnableFn      = control.EnableAdapterByAlias
)

// arbitrate runs one tick of the route-arbitration state machine over the
// route-conflict findings, using the SAME snapshot detection used. Streaks and
// per-key applied-tier are tracked in the monitor-goroutine-local state; the
// set of adapters we Disabled lives on the Orchestrator (mutex-guarded) so
// shutdown / profile-switch in the main loop can restore them.
func (o *Orchestrator) arbitrate(ctx context.Context, profile string, status ownershipStatus, snap routediag.Snapshot, state *ownershipMonitorState) {
	// No uplink: every route finding is a symptom of the missing gateway, not
	// a competitor to reclaim from. Drop the escalation state so the first
	// conflict after the uplink returns starts from tier 1 again;
	// lastArbRestart stays (resetArbitration keeps it).
	if o.uplinkOffline() {
		if len(status.routeFindings) > 0 && !state.arbPausedOffline {
			state.arbPausedOffline = true
			logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
				"route arbitration: paused — no internet uplink, so no adapter holds a default route to reclaim; it resumes when the uplink returns")
		}
		state.resetArbitration()
		return
	}
	state.arbPausedOffline = false

	// Update streaks: increment keys in conflict this tick, drop keys that
	// cleared (which also resets their applied-tier so a fresh conflict
	// escalates from tier 1 again).
	present := make(map[string]bool, len(status.routeFindings))
	for _, f := range status.routeFindings {
		key := ownershipFindingKey(f)
		present[key] = true
		state.routeConflictStreak[key]++
	}
	for key := range state.routeConflictStreak {
		if !present[key] {
			delete(state.routeConflictStreak, key)
			delete(state.arbitrationStage, key)
		}
	}

	if o.cfg() == nil || o.cfg().Supervisor.RouteArbitration != config.RouteArbitrationActive {
		return // passive / disabled → warn-only (already emitted by the caller)
	}

	for _, f := range status.routeFindings {
		key := ownershipFindingKey(f)
		t := o.arbitrationTactic(profile, f, snap, state.routeConflictStreak[key])
		if t.action == arbNone {
			continue
		}
		if state.arbitrationStage[key] >= t.tier {
			continue // already applied this tier; wait for the next escalation
		}
		if t.action == arbRestart {
			if !state.lastArbRestart.IsZero() && time.Since(state.lastArbRestart) < arbRestartMinInterval {
				continue // rate-limited across episodes; the passive WARN stays visible
			}
		}
		if o.applyArbitration(ctx, t, snap) {
			state.arbitrationStage[key] = t.tier
			if t.action == arbRestart {
				state.lastArbRestart = time.Now()
			}
		}
	}
}

func (o *Orchestrator) arbitrationTactic(profile string, f events.ConfigFinding, snap routediag.Snapshot, streak int) arbiterTactic {
	owner := o.competingDefaultOwner(snap)
	client := strings.TrimSpace(f.Client)

	// proxy-self-tun requires BOTH: the matched client is a proxy-self-tun
	// kind AND the competing adapter alias actually matches that client
	// (cross-check, mitigates R5 misclassification — e.g. a real AnyConnect
	// mislabeled kind:karing must not be Disabled).
	isProxySelfTun := false
	if client != "" && o.cfg() != nil {
		if spec, ok := o.cfg().Clients[client]; ok && spec.Type == config.TypeProxy && config.IsProxySelfTunKind(spec.Kind) {
			if owner == "" || aliasMatchesClient(owner, client, spec) {
				isProxySelfTun = true
			}
		}
	}

	if isProxySelfTun {
		if streak >= arbStreakDisable && owner != "" {
			return arbiterTactic{action: arbDisable, target: owner, client: client, tier: 3,
				reason: fmt.Sprintf("proxy-self-tun %q TUN %q is holding the default route", client, owner)}
		}
		if streak >= arbStreakBoost && o.cfg().SingBox.TUNInterface != "" {
			return arbiterTactic{action: arbBoost, target: o.cfg().SingBox.TUNInterface, client: client, tier: 2,
				reason: fmt.Sprintf("boost sing-box TUN metric to reclaim default route from %q", client)}
		}
		return arbiterTactic{action: arbNone}
	}

	// Full-VPN / unknown owner: never disabled. Optional capitulation.
	if streak >= arbStreakStop && o.cfg() != nil && o.cfg().Supervisor.AutoStopOnRouteConflict {
		return arbiterTactic{action: arbStop, tier: 3,
			reason: fmt.Sprintf("full-VPN handover by %q held the default route — stopping sing-box (auto_stop_on_route_conflict)", owner)}
	}

	// Unknown owner (no client matched — Wi-Fi/Ethernet class): sing-box
	// lost its routes while its TUN is still up. A restart re-asserts the
	// split-/1 routes; a metric boost could not (nothing to outrank with).
	// client != "" means a known VPN client deliberately owns the route —
	// never restart over the user's channel (B15: that case is Info anyway
	// when Pilot keeps a backup route). owner == "" means no adapter holds a
	// default route at all: there is nothing to outrank, and the restart
	// would only tear the tunnels down.
	if client == "" && owner != "" && streak >= arbStreakRestart && o.cfg() != nil &&
		len(singboxTUNInterfaces(snap, o.cfg().SingBox.TUNInterface)) > 0 {
		return arbiterTactic{action: arbRestart, tier: 2,
			reason: fmt.Sprintf("unknown owner %q holds the default route while the sing-box TUN is up — restarting sing-box to re-assert its routes", owner)}
	}
	return arbiterTactic{action: arbNone}
}

func (o *Orchestrator) applyArbitration(ctx context.Context, t arbiterTactic, snap routediag.Snapshot) bool {
	switch t.action {
	case arbBoost:
		ifaces := singboxTUNInterfaces(snap, t.target)
		if len(ifaces) == 0 {
			return false
		}
		applied := false
		for _, ip := range ifaces {
			if err := arbiterBoostMetricFn(ctx, ip.index, ip.family, 1); err != nil {
				logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, t.client,
					fmt.Sprintf("route arbitration: boost %s metric on %q failed: %v", ip.family, t.target, err))
				continue
			}
			applied = true
		}
		if applied {
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, t.client,
				"route arbitration (tier 2): "+t.reason)
			o.emitArbitrationAlert(t)
		}
		return applied
	case arbDisable:
		if err := arbiterDisableFn(ctx, t.target); err != nil {
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, t.client,
				fmt.Sprintf("route arbitration: Disable competing TUN %q failed: %v", t.target, err))
			return false
		}
		o.markArbiterDisabled(t.target, t.client)
		if err := o.journal.Append(journal.OpAdapterDisable, t.target, map[string]string{"by": "arbitration"}); err != nil {
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("route arbitration: journal append failed: %v", err))
		}
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, t.client,
			fmt.Sprintf("route arbitration (tier 3): Disabled competing TUN %q — %s. It is re-enabled on watchdog shutdown / profile switch.", t.target, t.reason))
		o.emitArbitrationAlert(t)
		return true
	case arbStop:
		select {
		case o.singboxStopCh <- struct{}{}:
		default:
		}
		logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, t.client,
			"route arbitration (tier 3): "+t.reason)
		o.emitArbitrationAlert(t)
		return true
	case arbRestart:
		if o.cmds == nil {
			return false
		}
		select {
		case o.cmds.In <- events.CmdRestart{}:
		default:
			return false // command queue full — retry next tick
		}
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			"route arbitration (tier 2): "+t.reason)
		o.emitArbitrationAlert(t)
		return true
	}
	return false
}

func (o *Orchestrator) emitArbitrationAlert(t arbiterTactic) {
	o.emitRuntimeAlert(events.ConfigFinding{
		Level:      routediag.LevelWarn,
		Field:      "routes.arbitration",
		Client:     t.client,
		Message:    fmt.Sprintf("route arbitration tier %d: %s", t.tier, t.reason),
		Suggestion: "set supervisor.route_arbitration: passive to disable automatic reclaim",
	})
}

// competingDefaultOwner returns the alias of the first non-sing-box adapter
// owning a default route in the snapshot, or "".
func (o *Orchestrator) competingDefaultOwner(snap routediag.Snapshot) string {
	tun := ""
	if o.cfg() != nil {
		tun = o.cfg().SingBox.TUNInterface
	}
	for _, r := range snap.DefaultRoutes {
		if r.DestinationPrefix != "0.0.0.0/0" && r.DestinationPrefix != "::/0" {
			continue
		}
		alias := strings.TrimSpace(r.InterfaceAlias)
		if alias == "" {
			continue
		}
		if tun != "" && strings.EqualFold(alias, tun) {
			continue
		}
		return alias
	}
	return ""
}

type tunIface struct {
	index  int
	family string
}

func singboxTUNInterfaces(snap routediag.Snapshot, tunAlias string) []tunIface {
	tunAlias = strings.TrimSpace(tunAlias)
	if tunAlias == "" {
		return nil
	}
	var out []tunIface
	for _, ip := range snap.IPInterfaces {
		if !strings.EqualFold(strings.TrimSpace(ip.InterfaceAlias), tunAlias) {
			continue
		}
		if ip.InterfaceIndex <= 0 {
			continue
		}
		out = append(out, tunIface{index: ip.InterfaceIndex, family: ip.AddressFamily})
	}
	return out
}

func aliasMatchesClient(alias, name string, spec config.ClientSpec) bool {
	lower := strings.ToLower(alias)
	for _, n := range clientmeta.TextNeedles(name, spec) {
		if n != "" && strings.Contains(lower, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// ---- disabled-adapter tracking (mutex-guarded: monitor goroutine writes,
// main-loop shutdown / profile-switch read & restore) -------------------

func (o *Orchestrator) markArbiterDisabled(alias, client string) {
	o.arbiterMu.Lock()
	defer o.arbiterMu.Unlock()
	if o.arbiterDisabled == nil {
		o.arbiterDisabled = map[string]string{}
	}
	o.arbiterDisabled[alias] = client
}

// restoreArbiterDisabled re-enables every adapter the arbiter Disabled. Used on
// graceful shutdown. Best-effort: failures WARN but never block shutdown.
func (o *Orchestrator) restoreArbiterDisabled(ctx context.Context) {
	o.arbiterMu.Lock()
	aliases := make([]string, 0, len(o.arbiterDisabled))
	for a := range o.arbiterDisabled {
		aliases = append(aliases, a)
	}
	o.arbiterMu.Unlock()
	for _, a := range aliases {
		if err := arbiterEnableFn(ctx, a); err != nil {
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("route arbitration: re-Enable %q on shutdown failed: %v — recover manually: Enable-NetAdapter -Name %q -Confirm:$false", a, err, a))
			continue
		}
		o.arbiterMu.Lock()
		delete(o.arbiterDisabled, a)
		o.arbiterMu.Unlock()
		if err := o.journal.Append(journal.OpAdapterEnable, a, nil); err != nil {
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("route arbitration: journal append failed: %v", err))
		}
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			fmt.Sprintf("route arbitration: re-Enabled %q on shutdown", a))
	}
}

// restoreArbiterDisabledForSwitch re-enables adapters whose owning client is no
// longer in the new active profile (the others stay Disabled — they will be
// re-asserted by the monitor if still conflicting in the new profile).
func (o *Orchestrator) restoreArbiterDisabledForSwitch(ctx context.Context, newProfile string) {
	activeClients := map[string]bool{}
	for _, c := range o.activeProfileProxyClients(newProfile) {
		activeClients[c] = true
	}
	o.arbiterMu.Lock()
	var toRestore []string
	for alias, client := range o.arbiterDisabled {
		if client == "" || !activeClients[client] {
			toRestore = append(toRestore, alias)
		}
	}
	o.arbiterMu.Unlock()
	for _, a := range toRestore {
		if err := arbiterEnableFn(ctx, a); err != nil {
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("route arbitration: re-Enable %q on profile switch failed: %v", a, err))
			continue
		}
		o.arbiterMu.Lock()
		delete(o.arbiterDisabled, a)
		o.arbiterMu.Unlock()
		if err := o.journal.Append(journal.OpAdapterEnable, a, nil); err != nil {
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("route arbitration: journal append failed: %v", err))
		}
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			fmt.Sprintf("route arbitration: re-Enabled %q (owning client left the active profile)", a))
	}
}

func arbiterRestoreCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 30*time.Second)
}
