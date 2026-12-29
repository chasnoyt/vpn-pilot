package orchestrator

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"time"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/sbgen"
)

// Fail-closed routing (routing.on_client_down: block). sbgen wraps every
// client in a `pilot-via-<client>` selector over [<client>, block]; this guard
// is the half that moves it. While a client's watched routing surface (proxy
// port / tunnel adapter) is down, its selector points at `block`, so traffic
// aimed at that client rejects instantly instead of dialling a dead
// port/adapter for as long as the client stays down. When the surface comes
// back, the selector returns to the client.
//
// Per-client fallback (clients.<name>.on_down): the down member is the
// configured fallback exit instead of `block` (sbgen.FailClosedDownMember —
// a third selector member), and when on_down.dns is set the client's DNS
// fallback rule-set (sbgen.FailClosedDNSFallbackRuleSetPath) is armed in
// lockstep so names split-resolved through the dead client answer from the
// fallback server. Same verdict, same debounce, same instant restore.
//
// Recovery discipline (guards-recovery.md):
//   - detection is the activator's own Up/Down verdict — the same debounced,
//     Refused-vs-TimedOut-aware watcher the client row and doctor already use,
//     not a second opinion invented here;
//   - the action is reversible, costs one loopback call, and touches nothing
//     outside our own generated config (no third-party client, no OS state);
//   - blocking is confirmed over failClosedConfirmTicks consecutive ticks,
//     while restoring is immediate (polled every failClosedReleasePoll between
//     ticks): a client that reports Up is proof of life, a client that reports
//     Down for one tick may just be flapping;
//   - an unreachable clash_api (sing-box starting, restarting, or down) leaves
//     the state alone — liveness is another surface's story.

// failClosedGuardInterval paces the guard loop. Package var so tests compress
// it. Chosen shorter than the egress selector guard: this loop decides whether
// traffic flows, not merely which egress it flows through.
var failClosedGuardInterval = 5 * time.Second

// failClosedReleasePoll is how often, between ticks, the guard looks for a
// held-down client that is Up again. Holding is counted on ticks only; the
// release is "the first Up", and waiting a tick for it rejected flows through
// a tunnel that was already up (2026-10-04 07:53:35 Up, routes re-opened at
// :38). The poll reads activator states only — no clash_api call unless there
// is something to release — because master clients publish no event on Up.
var failClosedReleasePoll = 500 * time.Millisecond

// failClosedConfirmTicks is how many consecutive non-Up observations block a
// client's routes. Two ticks (~10s) outlast the listener flaps measured on
// this box (2-10s, see guards-recovery.md) so a self-healing gap never cuts
// traffic that was about to work anyway.
const failClosedConfirmTicks = 2

// Early arm (2026-08-31). The confirmed path above needs ~30-45s from first
// failure to armed (activator grace + confirm ticks) and the whole window
// runs as an unpaced storm — CPU hit 96% before arming on 2026-08-30 18:40.
// Worse, a half-alive egress (port answers, tunnel dead: `socks5: request
// rejected` bursts on 2026-08-31 08:36) keeps the probe verdict Up, so the
// confirmed path never arms at all while flows fail.
//
// The early path arms on IN-BAND evidence instead: failure lines the
// sing-box data plane itself printed for flows that really dialled the
// egress and really failed. The out-of-band probe can hallucinate a down
// listener when the host freezes this process's threads
// (guards-recovery.md, "замёрзшая проба судит хост"); the data plane cannot
// — a frozen watchdog merely delivers real failure lines late, which is why
// the burst window is measured in sing-box's OWN uptime-seconds stamped on
// each line, not in this process's arrival clock.
//
// Auto-recovery discipline (guards-recovery.md): the action is the already
// owner-approved routing-layer reject, merely earlier; it is reversible,
// touches only our generated rule-set files, and carries a cushion — an
// early arm self-expires after failClosedEarlyArmTTL unless the confirmed
// path takes over, so a false burst costs seconds of new-flow rejects, not
// an outage. While armed, fall-through flows stop reaching the egress, the
// failure stream dries up, and expiry re-probes reality with a handful of
// sacrificial flows: still broken → re-arms within seconds, healed →
// traffic resumes.
var (
	// failClosedEarlyArmThreshold within failClosedEarlyArmWindowSec arms
	// early. Calibrated against both measured storm modes: 2026-08-30 saw
	// ~6 dial-timeout lines in 16s, 2026-08-31 saw 7 socks5 rejects in 1s;
	// ordinary churn (a client rotating connections on reconfigure) never
	// sustains 5 failures in 10s — and reconfigure windows are additionally
	// gated off at the source (proxyTransitionActive).
	failClosedEarlyArmThreshold       = 5
	failClosedEarlyArmWindowSec int64 = 10
	failClosedEarlyArmTTL             = 20 * time.Second
)

// failClosedFlowFailure is one attributed upstream flow failure delivered by
// the sing-box log pipeline (socks5 reject or loopback dial failure).
// uptimeSec is the [NNNNN] uptime stamp sing-box printed on the line; -1
// when the line carried none (such lines never count toward a burst).
type failClosedFlowFailure struct {
	client    string
	uptimeSec int64
}

// failClosedState carries the guard's per-episode memory: how long each client
// has looked down, what we last asserted, and whether the clash_api failure
// has already been logged (once per episode, not once per tick).
type failClosedState struct {
	downTicks        map[string]int
	asserted         map[string]string
	failedLogged     bool
	profile          string
	ruleSetArmed     bool
	ruleSetHasState  bool
	ruleSetErrLogged bool

	// Early-arm memory: the burst of in-band failure uptime-stamps for the
	// default egress client, the wall-clock deadline an early arm expires
	// at, and whether the current armed episode is early-only (drives the
	// disarm log wording — an expired cushion is not "the egress is back").
	burstUptimes  []int64
	earlyArmUntil time.Time
	earlyArmed    bool

	// Per-client DNS fallback memory: the last armed/disarmed state written
	// for each client with on_down.dns (drives transition logging), and the
	// once-per-episode write-failure latch.
	dnsFallbackArmed     map[string]bool
	dnsFallbackErrLogged bool

	// verdict is the last down/up verdict reported to the client-down
	// observer per client, so it hears transitions, not ticks.
	verdict map[string]bool
}

func newFailClosedState(profile string) *failClosedState {
	return &failClosedState{
		downTicks:        map[string]int{},
		asserted:         map[string]string{},
		profile:          profile,
		dnsFallbackArmed: map[string]bool{},
		verdict:          map[string]bool{},
	}
}

// notifyVerdict forwards a client's verdict to the observer on transitions
// only: the first observation is reported only when it is down (a client
// that starts Up is the steady state nobody needs to hear about).
func (o *Orchestrator) notifyVerdict(name string, down bool, state *failClosedState) {
	o.noteRouteVerdict(name, down)
	prev, had := state.verdict[name]
	state.verdict[name] = down
	if had && prev == down {
		return
	}
	if !had && !down {
		return
	}
	if o.clientDownObserver != nil {
		o.clientDownObserver(name, down)
	}
}

// startFailClosedGuard launches the selector loop. No-op unless
// routing.on_client_down is `block` in auto config mode. The returned channel
// receives the active profile on switches (same contract as the other guard
// loops) — the guard needs it to know which client backs route.final.
func (o *Orchestrator) startFailClosedGuard(ctx context.Context, profile string) profileUpdates {
	if o.cfg() == nil || !o.cfg().FailClosedOnClientDown() {
		return nil
	}
	profiles := newProfileUpdates()
	o.goBackgroundWriter(func() {
		state := newFailClosedState(profile)
		ticker := time.NewTicker(failClosedGuardInterval)
		defer ticker.Stop()
		release := time.NewTicker(failClosedReleasePoll)
		defer release.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-profiles:
				state.profile = p
				state.burstUptimes = nil
				state.earlyArmUntil = time.Time{}
			case ev := <-o.failClosedFlowCh:
				o.noteFailClosedFlowFailure(ev, state)
			case <-ticker.C:
				o.assertFailClosed(ctx, state)
			case <-release.C:
				o.releaseFailClosed(ctx, state)
			}
		}
	})
	return profiles
}

// noteFailClosedFlowFailure folds one in-band failure into the early-arm
// burst counter and arms the drop layer the moment the threshold crosses —
// without waiting for the next tick, because the tick cadence is exactly the
// latency this path exists to remove. Runs on the guard goroutine (channel
// case), so it shares state with the tick handler race-free.
func (o *Orchestrator) noteFailClosedFlowFailure(ev failClosedFlowFailure, state *failClosedState) {
	if ev.uptimeSec < 0 || ev.client == "" {
		return
	}
	if ev.client != sbgen.DefaultEgressClient(o.cfg(), state.profile) {
		return
	}
	// A restarted sing-box resets its uptime clock; a stamp older than the
	// newest seen means a new process, not time travel — start a fresh burst.
	if n := len(state.burstUptimes); n > 0 && ev.uptimeSec < state.burstUptimes[n-1]-failClosedEarlyArmWindowSec {
		state.burstUptimes = nil
	}
	cut := ev.uptimeSec - failClosedEarlyArmWindowSec
	kept := state.burstUptimes[:0]
	for _, t := range state.burstUptimes {
		if t >= cut {
			kept = append(kept, t)
		}
	}
	state.burstUptimes = append(kept, ev.uptimeSec)
	if len(state.burstUptimes) < failClosedEarlyArmThreshold {
		return
	}
	state.earlyArmUntil = time.Now().Add(failClosedEarlyArmTTL)
	state.burstUptimes = nil
	o.assertFailClosedRuleSet(true, true, state)
}

// assertFailClosed makes every client's selector match that client's current
// routing surface. One clash_api read per client per tick; a write only on a
// real transition. The default egress client additionally arms/disarms the
// terminal drop rule-set (see sbgen's fail-closed reject escalation): while
// it is confirmed down, TUN traffic falling through to route.final is
// rejected at route time with sing-box's flood-paced reject action instead
// of storming EPERM through the legacy block outbound.
func (o *Orchestrator) assertFailClosed(ctx context.Context, state *failClosedState) {
	clients := o.underlayClients()
	if len(clients) == 0 {
		return
	}
	client := o.clashSelector()
	if client == nil {
		return
	}
	now := time.Now()
	cfg := o.cfg()
	egress := sbgen.DefaultEgressClient(cfg, state.profile)
	for _, c := range clients {
		o.assertFailClosedClient(ctx, client, cfg, egress, c, now, state)
	}
}

// assertFailClosedClient folds one client's observation into its verdict and
// makes its selector, DNS fallback and (for the default egress) the drop
// rule-set match it.
func (o *Orchestrator) assertFailClosedClient(ctx context.Context, client clashSelectorClient, cfg *config.Config, egress string, c underlayRef, now time.Time, state *failClosedState) {
	want := state.want(c, o.proxyTransitions.active(c.name, now), sbgen.FailClosedDownMember(cfg, c.name))
	o.applyFailClosed(ctx, client, c.name, want, state)
	o.notifyVerdict(c.name, want != c.name, state)
	if cfg != nil && cfg.Clients[c.name].OnDown.DNS != "" {
		o.assertFailClosedDNSFallback(cfg, c.name, want != c.name, state)
	}
	if c.name == egress {
		// Only a verdict of `block` turns the TUN residue into a reject
		// storm; an egress that fell back to another exit keeps flowing.
		confirmed := want == failClosedBlockMember
		early := !confirmed && now.Before(state.earlyArmUntil)
		o.assertFailClosedRuleSet(confirmed || early, early, state)
	}
}

// releaseFailClosed re-opens, between ticks, the routes of every held-down
// client that is Up again — the same per-client step a tick would take for it.
// A client that is not Up is left to the tick: counting it here would shorten
// the hold debounce.
func (o *Orchestrator) releaseFailClosed(ctx context.Context, state *failClosedState) {
	var up []underlayRef
	for name, down := range state.verdict {
		if !down {
			continue
		}
		if st, watched := o.underlayState(name); watched && st == activator.StateUp {
			up = append(up, underlayRef{name: name, state: st})
		}
	}
	if len(up) == 0 {
		return
	}
	client := o.clashSelector()
	if client == nil {
		return
	}
	now := time.Now()
	cfg := o.cfg()
	egress := sbgen.DefaultEgressClient(cfg, state.profile)
	for _, c := range up {
		o.assertFailClosedClient(ctx, client, cfg, egress, c, now, state)
	}
}

// want folds one observation into the client's verdict and returns the
// selector member its routes should use: the client itself, or downMember
// (`block`, or the client's configured fallback exit).
func (s *failClosedState) want(c underlayRef, inTransition bool, downMember string) string {
	up := c.state == activator.StateUp
	switch {
	case up:
		s.downTicks[c.name] = 0
	case inTransition:
		// The native client is reconfiguring itself (Karing turning its own TUN
		// off briefly restarts its listener). Hold the standing verdict instead
		// of counting a known-transient gap as a new one.
	default:
		s.downTicks[c.name]++
	}
	if !up && s.downTicks[c.name] >= failClosedConfirmTicks {
		if downMember == "" {
			return failClosedBlockMember
		}
		return downMember
	}
	return c.name
}

// failClosedBlockMember is the selector member that rejects. Mirrors sbgen's
// universal `block` outbound tag.
const failClosedBlockMember = "block"

// applyFailClosed reads the selector and flips it when it drifts from want.
// Read errors are silent (sing-box unreachable); write errors log once per
// episode; every real flip logs, because a routing change the user cannot see
// in the log is a routing change that never happened as far as forensics go.
func (o *Orchestrator) applyFailClosed(ctx context.Context, client clashSelectorClient, name, want string, state *failClosedState) {
	tag := sbgen.FailClosedSelectorTag(name)
	cctx, cancel := context.WithTimeout(ctx, selectorCallTimeout)
	defer cancel()

	current, err := client.SelectorNow(cctx, tag)
	if err != nil {
		return
	}
	if current == want {
		state.asserted[name] = want
		return
	}
	if err := client.SwitchSelector(cctx, tag, want); err != nil {
		if !state.failedLogged {
			state.failedLogged = true
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, name,
				fmt.Sprintf("fail-closed routing: flip %q → %q failed: %v — routes keep dialling the underlay", tag, want, err))
		}
		return
	}
	state.failedLogged = false
	state.asserted[name] = want
	if want == failClosedBlockMember {
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, name,
			fmt.Sprintf("fail-closed routing: %s is down — traffic routed via %s now rejects instead of dialling a dead underlay", name, name))
		return
	}
	if want != name {
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, name,
			fmt.Sprintf("fail-closed routing: %s is down — traffic routed via %s now falls back to %s instead of dialling a dead underlay", name, name, want))
		return
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, name,
		fmt.Sprintf("fail-closed routing: %s is up — traffic routed via %s resumes", name, name))
}

// assertFailClosedDNSFallback keeps one client's DNS fallback rule-set in the
// state its verdict demands: armed (every suffix split-resolved via the
// client) while the client is confirmed down, disarmed (match nothing) while
// it is up. Same contract as assertFailClosedRuleSet — read the small file
// every tick so a regen or hand edit is corrected, write only on drift so
// sing-box's fswatch sees one reload per real transition, log only on a real
// transition.
func (o *Orchestrator) assertFailClosedDNSFallback(cfg *config.Config, name string, down bool, state *failClosedState) {
	path := sbgen.FailClosedDNSFallbackRuleSetPath(cfg, name)
	want := sbgen.FailClosedDNSFallbackRuleSetDisarmed
	if down {
		want = sbgen.FailClosedDNSFallbackRuleSetArmed(cfg, name)
	}
	current, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(current, want) {
		if err := writeFailClosedRuleSet(path, want); err != nil {
			if !state.dnsFallbackErrLogged {
				state.dnsFallbackErrLogged = true
				logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, name,
					fmt.Sprintf("fail-closed routing: DNS fallback rule-set write failed: %v — names split-resolved via %s keep using their own resolver", err, name))
			}
			return
		}
		state.dnsFallbackErrLogged = false
	}
	prev, had := state.dnsFallbackArmed[name]
	state.dnsFallbackArmed[name] = down
	if had && prev == down {
		return
	}
	if !had && !down {
		return // steady state at start: nothing happened worth a line
	}
	server := cfg.Clients[name].OnDown.DNS
	if down {
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, name,
			fmt.Sprintf("fail-closed routing: %s is down — names split-resolved via %s now resolve through dns server %q", name, name, server))
		return
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, name,
		fmt.Sprintf("fail-closed routing: %s is up — names split-resolved via %s use their own resolver again", name, name))
}

// assertFailClosedRuleSet keeps both fail-closed rule-set files (route drop
// + DNS drop — they always move together) in the state the default egress
// client's verdict demands. Reading the ~60-byte files every tick keeps the
// guard honest against resets it did not perform (a config regen
// re-materialising a file, a hand edit); a write happens only when content
// actually drifts from want, so fswatch inside sing-box sees one reload per
// real transition, not one per tick. `early` marks an arm driven by the
// in-band burst counter rather than a confirmed-down verdict; it only
// affects the transition log wording.
func (o *Orchestrator) assertFailClosedRuleSet(armed, early bool, state *failClosedState) {
	files := []struct {
		path     string
		disarmed []byte
		armed    []byte
	}{
		{sbgen.FailClosedRuleSetPath(o.cfg()), sbgen.FailClosedRuleSetDisarmed, sbgen.FailClosedRuleSetArmed},
		{sbgen.FailClosedDNSRuleSetPath(o.cfg()), sbgen.FailClosedDNSRuleSetDisarmed, sbgen.FailClosedDNSRuleSetArmed},
	}
	for _, f := range files {
		want := f.disarmed
		if armed {
			want = f.armed
		}
		current, err := os.ReadFile(f.path)
		if err == nil && bytes.Equal(current, want) {
			continue
		}
		if err := writeFailClosedRuleSet(f.path, want); err != nil {
			if !state.ruleSetErrLogged {
				state.ruleSetErrLogged = true
				logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
					fmt.Sprintf("fail-closed routing: rule-set write failed: %v — default-egress traffic keeps rejecting through the block outbound only", err))
			}
			return
		}
	}
	state.ruleSetErrLogged = false
	transitioned := !state.ruleSetHasState || state.ruleSetArmed != armed
	state.recordRuleSet(armed)
	if armed {
		// A confirmed verdict while armed upgrades an early episode: the
		// eventual disarm then reports a real recovery, not an expired
		// cushion.
		if !early {
			state.earlyArmed = false
		} else if transitioned {
			state.earlyArmed = true
		}
	}
	if !transitioned {
		return
	}
	if armed {
		if early {
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("fail-closed routing: %d upstream flow failures within %ds from the default egress — routing-layer reject armed early (self-expires in %s unless the outage is confirmed)",
					failClosedEarlyArmThreshold, failClosedEarlyArmWindowSec, failClosedEarlyArmTTL))
			return
		}
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			"fail-closed routing: default egress is down — remaining TUN traffic now rejects at the routing layer (flood-paced, drops under retry storms)")
		return
	}
	if state.earlyArmed {
		state.earlyArmed = false
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			"fail-closed routing: early arm expired without a confirmed outage — routing-layer reject disarmed")
		return
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		"fail-closed routing: default egress is back — routing-layer reject disarmed")
}

func (s *failClosedState) recordRuleSet(armed bool) {
	s.ruleSetArmed = armed
	s.ruleSetHasState = true
}

// writeFailClosedRuleSet mirrors sbgen.Write's tmp+rename dance so sing-box's
// fswatch never observes a half-written rule-set.
func writeFailClosedRuleSet(path string, content []byte) error {
	ruleSetFileMu.Lock()
	defer ruleSetFileMu.Unlock()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, content, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		if rerr := os.Remove(path); rerr == nil {
			if err2 := os.Rename(tmp, path); err2 == nil {
				return nil
			}
		}
		return err
	}
	return nil
}

// underlayRef is one watched client as the guard sees it: its name and the
// state its activator reports right now.
type underlayRef struct {
	name  string
	state activator.State
}

// setUnderlayClients publishes the active client set for the guard. Called
// wherever the main loop changes that set (start, profile switch, activator
// rebuild); the slice is copied so the guard never reads a slice the main
// loop is writing.
func (o *Orchestrator) setUnderlayClients(clients []clientEntry) {
	refs := make([]clientEntry, len(clients))
	copy(refs, clients)
	o.underlayMu.Lock()
	o.underlay = refs
	o.underlayMu.Unlock()
}

// underlayClients samples every watched client's current state.
func (o *Orchestrator) underlayClients() []underlayRef {
	o.underlayMu.Lock()
	refs := o.underlay
	o.underlayMu.Unlock()
	out := make([]underlayRef, 0, len(refs))
	for _, c := range refs {
		if c.a == nil {
			continue
		}
		out = append(out, underlayRef{name: c.name, state: c.a.Observe()})
	}
	return out
}
