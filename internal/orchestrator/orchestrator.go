// Package orchestrator wires the routing stack together: sing-box is the
// single routing owner, and profile clients are underlay clients consumed
// through adapters or local proxy ports. It enforces startup / shutdown
// ordering and fans client adapter/port degradation signals back into the
// appropriate activator so a run_by=user VPN GUI coming and going is reported
// as routing degradation, not hidden as process liveness noise.
package orchestrator

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/journal"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/probe"
	"singbox-watchdog/internal/process"
	"singbox-watchdog/internal/sbgen"
	"singbox-watchdog/internal/vpnconfig"
)

type Orchestrator struct {
	// cfgPtr is the published config snapshot (see config_snapshot.go). Read
	// through o.cfg(); replaced through PublishConfig; never mutated in place.
	cfgPtr *configSnapshot
	bus    *events.Bus
	cmds   *events.Commands
	log    zerolog.Logger

	// Test-only seams. Production path uses activator.New / buildSingBoxActivator
	// directly; tests set these to inject mock activators without spawning real
	// processes or watchers. nil = production path.
	activatorFactory        func(name string, spec config.ClientSpec, defaults config.Supervisor) (activator.Activator, error)
	singBoxFactory          func() activator.Activator
	singBoxActivatorFactory func(jsonPath, profile string) activator.Activator

	// doctorRun is invoked on CmdRunDoctor and after a successful CmdSwitchProfile.
	// Injected from main so the orchestrator doesn't import internal/doctor
	// (which would pull live-system calls into orchestrator tests). nil = skip;
	// production always sets this.
	doctorRun func(profile string) []events.ConfigFinding

	// activeObserver hears every applied profile switch and config reload
	// with the snapshot and profile now in effect (B147). The host-level
	// guards started outside the orchestrator (wintunguard, proxyguard,
	// dnscleanup, nrptguard, tunnelhealth, proxyhealth) rebind their sets on
	// it. Called on the Run goroutine: it must not block.
	activeObserver func(cfg *config.Config, profile string)

	// clientDownObserver hears the fail-closed guard's per-client verdict
	// transitions (routing.on_client_down: block): down after the confirm
	// ticks, up on the first Up. nrptguard gates the corp resolvers of a
	// client's NRPT rule on it. Called on the guard goroutine: it must not
	// block. nil = nobody listens.
	clientDownObserver func(client string, down bool)

	// uplinkGate is the internet-uplink verdict (SetUplinkGate); nil = always
	// online.
	uplinkGate UplinkVerdict

	// singboxCur is the sing-box activator startSingBox last started (any
	// path: first start, restart, reload, switch). RoutingReady reads it from
	// the CLI activators' goroutines.
	singboxCur atomic.Pointer[singBoxHolder]

	// clashFactory is the test seam for hot profile switching's clash_api
	// selector client. nil = production path (probe.NewClashClient from cfg).
	clashFactory func() clashSelectorClient

	proxyTransitions *proxyTransitionTracker

	// Route arbitration (B49). singboxStopCh carries the full-VPN-handover
	// capitulation request from the monitor goroutine to the main loop;
	// arbiterResetCh tells the monitor to reset escalation after a sing-box
	// restart. arbiterDisabled (alias -> owning client) tracks adapters the
	// arbiter Disabled so shutdown / profile-switch can restore them; it is
	// written by the monitor goroutine and read by the main loop, hence the
	// mutex. All channels are nil-safe in select (tests constructing
	// Orchestrator{} directly simply never fire these cases).
	singboxStopCh   chan struct{}
	arbiterResetCh  chan struct{}
	arbiterMu       sync.Mutex
	arbiterDisabled map[string]string

	// journal persists arbitration adapter Disables for crash recovery
	// (B26). Nil-safe via journal.Append semantics.
	journal *journal.Journal

	// bgWriters counts the guard loops that write rule-set files next to the
	// effective config; Run joins them before it returns (bgwriters.go).
	bgWriters sync.WaitGroup

	// upstreamRejectSink receives attributed `socks5: request rejected` lines
	// from the sing-box log pipeline so the underlay resource watcher can
	// correlate them with that client's thread/handle curve. nil = no sink.
	upstreamRejectSink func(client string, at time.Time)

	// failClosedFlowCh carries attributed upstream flow failures (socks5
	// rejects + loopback dial failures) from the sing-box log pipeline into
	// the fail-closed guard's early-arm burst counter. Buffered; senders
	// drop on overflow — a full buffer during a storm loses nothing, the
	// burst threshold crossed long ago. nil-safe (tests constructing
	// Orchestrator{} directly never fire the send).
	failClosedFlowCh chan failClosedFlowFailure

	// ruleSetReloadCh carries the tags of rule-sets sing-box failed to
	// re-read, from the log pipeline to the repair loop (ruleset_repair.go).
	// nil-safe like failClosedFlowCh.
	ruleSetReloadCh chan string

	// underlay is the active client set the fail-closed guard samples
	// (routing.on_client_down: block). The main loop replaces it on start,
	// profile switch and activator rebuild; the guard goroutine reads it,
	// hence the mutex.
	underlayMu sync.Mutex
	underlay   []clientEntry

	// activeProfile is the profile in effect (Run start, then every applied
	// switch/reload via notifyActive); routeDown is the fail-closed guard's
	// last per-client verdict. Both are read from the sing-box log pipeline's
	// goroutine by egressOwner.
	activeProfile atomic.Value // string
	routeDownMu   sync.Mutex
	routeDown     map[string]bool

	// egressAlarm turns the sing-box pipeline's tallied outbound failures
	// into one "outbound connections failing" runtime alert with its own
	// raise/clear (egress_alarm.go). nil-safe.
	egressAlarm *egressAlarm

	// listenerFlapSink receives one call per proxy-listener drop->recover cycle
	// that an attach activator absorbed inside its recovery window, so the
	// underlay watcher can turn the *rate* into a finding (a single flap is
	// noise; 27 a day is a diagnosis). nil = no sink.
	listenerFlapSink func(client string, at time.Time, down time.Duration)

	// egressFailureObserver hears every attributed outbound failure next to
	// the egress alarm — tunnel-health uses a timeout through a tunnel client
	// as its trigger to re-check that client's data plane. Called on the
	// sing-box log pipeline's goroutine: it must not block. nil = nobody.
	egressFailureObserver func(process.EgressFailure)

	// tunPlaneCheck is the injected doctor TUN TCP-plane check (see
	// tunplane.go); tunPlaneKickCh requests an out-of-cycle probe after a
	// sing-box (re)start. nil check disables the watcher; nil channel is safe
	// (kick degrades to a no-op).
	tunPlaneCheck  func() []events.ConfigFinding
	tunPlaneKickCh chan struct{}
}

var stopTimeoutPadding = 5 * time.Second

func New(cfg *config.Config, bus *events.Bus, cmds *events.Commands, log zerolog.Logger) *Orchestrator {
	return &Orchestrator{
		cfgPtr:           newConfigSnapshot(cfg),
		bus:              bus,
		cmds:             cmds,
		log:              log,
		proxyTransitions: newProxyTransitionTracker(),
		singboxStopCh:    make(chan struct{}, 1),
		arbiterResetCh:   make(chan struct{}, 1),
		arbiterDisabled:  map[string]string{},
		tunPlaneKickCh:   make(chan struct{}, 1),
		failClosedFlowCh: make(chan failClosedFlowFailure, 64),
		ruleSetReloadCh:  make(chan string, 16),
		egressAlarm:      &egressAlarm{},
	}
}

// SetJournal wires the crash-recovery journal (B26): route arbitration logs
// its adapter Disables/Enables so `watchdog recover` can undo what a crash
// never restored. Nil-safe — a nil journal disables persistence.
func (o *Orchestrator) SetJournal(j *journal.Journal) {
	o.journal = j
}

// SetActiveObserver wires the hook that hears each applied profile switch and
// config reload (see activeObserver). Call before Run; fn must not block.
func (o *Orchestrator) SetActiveObserver(fn func(cfg *config.Config, profile string)) {
	o.activeObserver = fn
}

// SetClientDownObserver wires the consumer of the fail-closed guard's
// per-client verdict transitions (nrptguard.SetClientDown). Call before
// Run; nil disables the feed. Only meaningful with
// routing.on_client_down: block — in pass mode the guard does not run and
// nothing is ever reported.
func (o *Orchestrator) SetClientDownObserver(fn func(client string, down bool)) {
	o.clientDownObserver = fn
}

// notifyActive tells the observer which snapshot and profile are now in
// effect. It runs after the in-orchestrator loops were re-pointed and before
// ProfileSwitched is published.
func (o *Orchestrator) notifyActive(profile string) {
	o.activeProfile.Store(profile)
	if o.activeObserver != nil {
		o.activeObserver(o.cfg(), profile)
	}
}

// SetDoctor wires a config-doctor closure. Call before Run; nil is a no-op
// and simply disables CmdRunDoctor / ConfigChecked emissions.
func (o *Orchestrator) SetDoctor(fn func(profile string) []events.ConfigFinding) {
	o.doctorRun = fn
}

// SetUpstreamRejectSink wires the underlay resource watcher's rejection sink
// (proxyhealth.Guard.NoteReject). Call before Run; nil simply disables the
// correlation and leaves the burst detector's own alert untouched.
func (o *Orchestrator) SetUpstreamRejectSink(fn func(client string, at time.Time)) {
	o.upstreamRejectSink = fn
}

// SetListenerFlapSink wires the underlay watcher's listener-flap sink
// (proxyhealth.Guard.NoteListenerFlap). Call before Run; nil leaves flaps
// unaggregated (they still appear as individual log lines).
func (o *Orchestrator) SetListenerFlapSink(fn func(client string, at time.Time, down time.Duration)) {
	o.listenerFlapSink = fn
}

// SetEgressFailureObserver wires a second consumer of the sing-box pipeline's
// attributed outbound failures (tunnelhealth.Guard.NoteEgressFailure). Call
// before Run; fn must not block.
func (o *Orchestrator) SetEgressFailureObserver(fn func(process.EgressFailure)) {
	o.egressFailureObserver = fn
}

// newActivator picks the test seam when set, otherwise the production factory.
// Activators that can report listener flaps get the sink wired here — the
// Factory signature stays free of orchestrator-wide plumbing (same pattern as
// the reject sink reaching the sing-box runner through LaunchParams).
func (o *Orchestrator) newActivator(name string, spec config.ClientSpec) (activator.Activator, error) {
	act, err := o.buildActivator(name, spec)
	if err != nil {
		return nil, err
	}
	if o.listenerFlapSink != nil {
		if r, ok := act.(activator.ListenerFlapReporter); ok {
			r.SetListenerFlapSink(o.listenerFlapSink)
		}
	}
	return act, nil
}

func (o *Orchestrator) buildActivator(name string, spec config.ClientSpec) (activator.Activator, error) {
	if o.activatorFactory != nil {
		return o.activatorFactory(name, spec, o.cfg().Supervisor)
	}
	return activator.New(name, spec, o.cfg().Supervisor)
}

// newSingBox builds the sing-box activator for the given profile.
//
// Test seams: when singBoxFactory is set, the returned activator is the mock
// and the auto-config generator is bypassed entirely (older tests construct
// Config without going through Load). When singBoxActivatorFactory is set, the
// generator still runs and the seam only replaces the process-backed activator.
//
// Production: in auto config mode the generator runs first; on success the
// freshly-rendered effective.json path is wired into the activator. On
// failure we return the error — the caller emits the ConfigError pair and
// installs configErrorActivator instead.
func (o *Orchestrator) newSingBox(profile string) (activator.Activator, error) {
	if o.singBoxFactory != nil {
		return o.singBoxFactory(), nil
	}
	// Missing binary is a config error, not a transient process failure.
	// Return an error here so the caller installs configErrorActivator instead
	// of a launchActivator that would restart-loop on every failed exec.
	if _, err := os.Stat(o.cfg().SingBox.Path); err != nil {
		return nil, fmt.Errorf("sing-box binary not found at %q — run scripts/fetch-singbox.ps1 to populate ./sing-box/sing-box.exe", o.cfg().SingBox.Path)
	}
	jsonPath, err := o.resolveSingBoxPath(profile)
	if err != nil {
		return nil, err
	}
	if o.singBoxActivatorFactory != nil {
		return o.singBoxActivatorFactory(jsonPath, profile), nil
	}
	return o.buildSingBoxActivator(jsonPath, profile), nil
}

// resolveSingBoxPath decides which JSON file sing-box should run on for the
// given active profile.
//
//   - auto   → sbgen.Write generates a fresh effective.json from YAML and
//     returns its path. Failure here is the ConfigError trigger.
//   - manual → returns cfg.SingBox.Config as-is; no generator call.
//   - empty mode (legacy / unloaded test cfg) → falls through to Config.
func (o *Orchestrator) resolveSingBoxPath(profile string) (string, error) {
	cfg := o.cfg() // one snapshot for the whole render (B119)
	if cfg.SingBox.ConfigMode == config.SingBoxConfigModeAuto {
		vpnProfiles := vpnconfig.Discover()
		if err := sbgen.Write(cfg, profile, vpnProfiles, cfg.SingBox.EffectivePath); err != nil {
			return "", err
		}
		return cfg.SingBox.EffectivePath, nil
	}
	return cfg.SingBox.Config, nil
}

// resolveTUNInterface picks the single interface name cleanupTUN should
// disable before sing-box starts. Per-mode source is enforced (no YAML/JSON
// mixing):
//
//   - cleanup=off    → "" (no-op)
//   - auto        → cfg.SingBox.TUNInterface (validated non-empty by Load)
//   - manual+auto → discover.ParseSingBoxConfig().TUNInterfaceName; on
//     parse failure or empty → "" + WARN.
func (o *Orchestrator) resolveTUNInterface() string {
	if o.cfg().SingBox.Cleanup == config.CleanupOff {
		return ""
	}
	if o.cfg().SingBox.ConfigMode == config.SingBoxConfigModeAuto {
		return o.cfg().SingBox.TUNInterface
	}
	if o.cfg().SingBox.Config == "" {
		return ""
	}
	info, err := discover.ParseSingBoxConfig(o.cfg().SingBox.Config)
	if err != nil || info.TUNInterfaceName == "" {
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			"cleanup=auto but no tun interface name found in sing-box JSON; cleanup disabled")
		return ""
	}
	return info.TUNInterfaceName
}

// emitConfigError pushes the one-shot ConfigError event onto the bus. The
// activator state transition (StateConfigError) is handled at the call site
// by installing configErrorActivator — the two are siblings, not
// cause-and-effect, but they must be set atomically.
func (o *Orchestrator) emitConfigError(err error) {
	o.emitConfigErrorWithCategory(err.Error(), "", nil)
}

func (o *Orchestrator) emitConfigErrorWithCategory(msg, category string, detail map[string]string) {
	logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, "",
		fmt.Sprintf("sing-box config error: %s", msg))
	o.bus.Publish(events.Event{
		Kind:              events.ConfigError,
		At:                time.Now(),
		ConfigErrMsg:      msg,
		ConfigErrCategory: category,
		ConfigErrDetail:   detail,
	})
}

func (o *Orchestrator) buildSingBoxForStart(profile string) activator.Activator {
	sb, err := o.newSingBox(profile)
	if err != nil {
		o.emitConfigError(err)
		return newConfigErrorActivator(err.Error())
	}
	for _, w := range validateSingBoxConfig(o.cfg(), o.singBoxJSONPathForValidate(), profile) {
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "", w)
	}
	return sb
}

func (o *Orchestrator) startSingBox(ctx context.Context, profile string, degraded chan<- degradation) (activator.Activator, error) {
	sb := o.buildSingBoxForStart(profile)
	if sb.Observe() != activator.StateConfigError {
		if err := o.waitForSingBoxPorts(ctx); err != nil {
			if ctx.Err() != nil {
				return sb, err
			}
			if portErr, ok := err.(*singBoxPortConflictError); ok {
				o.emitConfigErrorWithCategory(portErr.Error(), portErr.category(), portErr.detailMap())
			} else {
				o.emitConfigError(err)
			}
			sb = newConfigErrorActivator(err.Error())
		}
	}
	o.singboxCur.Store(&singBoxHolder{a: sb})
	// sing-box ends only when shutdown() or restartSingBox stops it, never with
	// the run context (B264): a signal cancels that context for every activator
	// at once, so sing-box got CTRL_BREAK in the same second the driven tunnels
	// began their disconnect, and their goodbye left over the raw uplink.
	deg, err := sb.Start(context.WithoutCancel(ctx), o.log, o.bus)
	if err != nil {
		return sb, err
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSingBox, "",
		"DNS resolver bypass active: port-53 traffic to live adapter resolvers bypasses sing-box (dynamic rule-set, route.rules[1])")
	go watchDeg(ctx, "sing-box", deg, degraded)
	return sb, nil
}

func (o *Orchestrator) restartSingBox(ctx context.Context, current activator.Activator, profile string, degraded chan<- degradation, reason string) (activator.Activator, bool) {
	if o.stopActivator(current) {
		o.cleanupStoppedSingBoxTUN()
	}
	sb, err := o.startSingBox(ctx, profile, degraded)
	if err != nil {
		if reason == "" {
			reason = "restart sing-box"
		}
		logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, "",
			fmt.Sprintf("%s failed: %v", reason, err))
		return sb, false
	}
	// Fresh sing-box re-asserts its routes; tell the arbiter to re-evaluate
	// any in-progress escalation from tier 1 (non-blocking; nil-safe).
	select {
	case o.arbiterResetCh <- struct{}{}:
	default:
	}
	// A fresh TUN deserves a fresh TCP-plane verdict — B133 has survived
	// sing-box restarts before, so "just restarted" proves nothing.
	o.kickTUNPlaneWatch()
	return sb, true
}

// clientEntry bundles a live activator with the degradation channel returned
// by its Start. When the activator's loop exits, the channel closes; the
// orchestrator rebuilds the activator in place so run_by=user client
// watchers keep catching the native GUI exposing its adapter/port again.
type clientEntry struct {
	name string
	a    activator.Activator
	deg  <-chan struct{}
	spec config.ClientSpec // what a was built from
}

// watchesTheSame reports whether an activator built from a still supervises what
// b describes: the same surface (adapter or port), brought up the same way. The
// commands and arguments are left out — a live session is not dropped for what
// only the next one will use, they apply when the pilot starts.
func watchesTheSame(a, b config.ClientSpec) bool {
	return a.RunBy == b.RunBy && a.Type == b.Type && a.Port == b.Port &&
		a.Adapter == b.Adapter && a.AdapterWatcher == b.AdapterWatcher
}

// Run blocks until ctx is cancelled or CmdShutdown arrives. It brings up every
// client in the active profile (non-blocking — run_by=user clients that
// are Down just show hints in the TUI), then starts sing-box. Shutdown is the
// reverse: sing-box first so no packets get routed into dying adapters, then
// clients — except tunnel sessions the pilot drives, which end before sing-box
// so their underlay never falls back to the raw uplink (B264).
func (o *Orchestrator) Run(ctx context.Context) error {
	return o.RunProfile(ctx, o.cfg().DefaultProfile)
}

// RunProfile starts the chosen client set without changing the YAML default.
func (o *Orchestrator) RunProfile(ctx context.Context, active string) error {
	// Deferred before cancel, so it runs after it: Run does not return while a
	// guard loop can still write a rule-set file next to the effective config.
	defer o.joinBackgroundWriters()
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// ---- clients ----
	o.activeProfile.Store(active)
	clients, err := o.startClientsForProfile(runCtx, active)
	if err != nil {
		// Any failure during client start is fatal to the run — callers rely on
		// orchestrator.Run returning only after a clean shutdown.
		o.shutdown(clients, nil)
		return err
	}
	o.setUnderlayClients(clients)

	// ---- main loop ----
	// The buffer is slack, not capacity: watchDeg waits for a busy loop instead
	// of dropping, so a reload to a bigger profile cannot lose a signal.
	degraded := make(chan degradation, maxProfileSize(o.cfg())+1)

	// ---- sing-box ----
	// ConfigError pair: buildSingBoxForStart emits the event and stands up a
	// placeholder activator in StateConfigError. Clients keep running
	// (parallel-start invariant); sing-box is not started until the next
	// successful regeneration.
	singbox, err := o.startSingBox(runCtx, active, degraded)
	if err != nil {
		o.shutdown(clients, nil)
		return fmt.Errorf("start sing-box: %w", err)
	}

	for i := range clients {
		go watchDeg(runCtx, clients[i].name, clients[i].deg, degraded)
	}
	probeProfiles := o.startProbeLoop(runCtx, active)
	ownershipProfiles := o.startOwnershipMonitorLoop(runCtx, active)
	egressAuditProfiles := o.startEgressAuditLoop(runCtx, active)
	egressVisibilityProfiles := o.startEgressVisibilityLoop(runCtx, active)
	directEgressProfiles := o.startDirectEgressLoop(runCtx, active)
	egressSelectorProfiles := o.startEgressSelectorGuard(runCtx, active)
	o.startEgressBridge(runCtx)                                   // B111: watchdog-native HTTP-CONNECT proxy front (no-op unless enabled)
	failClosedProfiles := o.startFailClosedGuard(runCtx, active)  // routing.on_client_down: block (no-op on pass)
	dynBypassProfiles := o.startDynamicBypassLoop(runCtx, active) // find_process removal: resolver + client-endpoint bypass lists
	o.startRuleSetRepairLoop(runCtx)                              // B265: rewrite a rule-set file sing-box failed to re-read
	o.startTUNPlaneWatch(runCtx)                                  // B133.detect: runtime TUN TCP-plane probe (no-op unless wired)
	o.kickTUNPlaneWatch()                                         // first verdict shortly after the initial sing-box start
	o.startSingBoxPerfLoop(runCtx)                                // observation-only CPU/conns series for outage forensics
	o.startUplinkAlerts(runCtx)                                   // "no internet uplink" chip (no-op without a gate)
	o.startEgressAlarm(runCtx)                                    // "outbound connections failing" chip from the failure tally

	// Every loop that follows the active profile. A reload keeps the profile, so
	// the probe and ownership loops, which read the config on each tick, need no
	// push there.
	reloadFeeds := profileFeeds{egressAuditProfiles, egressVisibilityProfiles, directEgressProfiles,
		egressSelectorProfiles, failClosedProfiles, dynBypassProfiles}
	switchFeeds := append(profileFeeds{probeProfiles, ownershipProfiles}, reloadFeeds...)

	for {
		select {
		case <-runCtx.Done():
			o.shutdown(clients, singbox)
			return nil

		case d := <-degraded:
			name := d.name
			// sing-box closing its degraded channel means its goroutine exited —
			// only happens on ctx cancel (a Frozen activator waits inside its own
			// loop). Either way, nothing to restart.
			if name == "sing-box" {
				continue
			}
			// run_by=user client activators close their channel on Up->Down
			// transitions; rebuild the activator in place so we keep watching for
			// the adapter/port to become available again.
			// Only the activator that sent the signal is rebuilt: after a switch
			// away and back, the name belongs to a new one that is running fine.
			if idx := findClient(clients, name); idx >= 0 && clients[idx].deg == d.deg {
				if err := o.restartClient(runCtx, clients, idx); err != nil {
					logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, name,
						fmt.Sprintf("rebuild activator failed: %v", err))
					continue
				}
				go watchDeg(runCtx, name, clients[idx].deg, degraded)
				o.setUnderlayClients(clients)
			}

		case <-o.singboxStopCh:
			// Route arbitration capitulation (auto_stop_on_route_conflict): a
			// full third-party VPN took the default route, so stop sing-box and
			// drop its TUN. Clients stay Up. Idempotent; CmdRestart re-starts it.
			if o.stopActivator(singbox) {
				o.cleanupStoppedSingBoxTUN()
			}
			logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, "",
				"sing-box stopped by route arbitration (auto_stop_on_route_conflict): a full-VPN handover held the default route")

		case cmd := <-o.cmds.In:
			switch c := cmd.(type) {
			case events.CmdShutdown:
				_ = c
				o.shutdown(clients, singbox)
				return nil
			case events.CmdRestart:
				var ok bool
				singbox, ok = o.restartSingBox(runCtx, singbox, active, degraded, "restart sing-box")
				if !ok {
					continue
				}
			case events.CmdRestartClient:
				if idx := findClient(clients, c.Name); idx >= 0 {
					clients[idx].a.Restart()
				}
			case events.CmdReconnectClient:
				o.reconnectClient(clients, c)
			case events.CmdRunDoctor:
				o.emitDoctorFindings(active)
			case events.CmdTraceURL:
				url := c.URL
				profile := active
				go o.emitTraceURL(runCtx, profile, url)
			case events.CmdPenalizeCompetingMetrics:
				metric := c.Metric
				profile := active
				go o.penalizeCompetingMetrics(runCtx, profile, metric)
			case events.CmdRestoreCompetingMetrics:
				threshold := c.Threshold
				profile := active
				go o.restoreCompetingMetrics(runCtx, profile, threshold)
			case events.CmdDisableCompetingProxyTUNAdapters:
				profile := active
				go o.disableCompetingProxyTUNAdapters(runCtx, profile)
			case events.CmdEnableDisabledProxyTUNAdapters:
				profile := active
				go o.enableDisabledProxyTUNAdapters(runCtx, profile)
			case events.CmdReloadProfile:
				// B119: the TUI hands over a validated, saved snapshot; adopt it
				// atomically BEFORE re-diffing so every loop below (and every
				// monitor tick from now on) reads the same new config. A nil
				// payload keeps the pre-B119 contract: re-diff what we have.
				prev := o.cfg()
				o.PublishConfig(c.Config)
				newClients, err := o.switchProfile(runCtx, clients, active, degraded)
				if err != nil {
					// Adopt what is actually running (switchProfile touches the
					// running set only after every new activator is built, so
					// this is normally the old set unchanged) and put the
					// previous snapshot back: sing-box still runs the effective
					// config rendered from it, and every loop must keep reading
					// the config the runtime actually reflects.
					clients = newClients
					o.setUnderlayClients(clients)
					o.PublishConfig(prev)
					// B124: the TUI adopted its edit on save; hand it back the
					// snapshot the runtime actually reflects so its panels and
					// its next edit start from what is running. Through the
					// state board — a dropped ConfigApplied would leave the
					// TUI editing a config nothing runs.
					o.bus.Publish(events.Event{Kind: events.ConfigApplied, At: time.Now(), Config: prev.Clone()})
					logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, "",
						fmt.Sprintf("reload profile %q failed: %v — keeping the previous configuration (the TUI is back on it; the file on disk still holds the rejected edit until the next save)", active, err))
					continue
				}
				clients = newClients
				o.setUnderlayClients(clients)
				if o.cfg().SingBox.ConfigMode == config.SingBoxConfigModeAuto {
					// B13.1: reloads fired by late client discovery often
					// re-render an identical effective config; the
					// unconditional restart used to suppress tunnel
					// underlays' pushed routes for nothing.
					if o.singBoxReloadUnchanged(singbox, active) {
						logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
							"profile reload: effective sing-box config unchanged — keeping the running instance")
					} else {
						singbox, _ = o.restartSingBox(runCtx, singbox, active, degraded, "restart sing-box on profile reload")
					}
				}
				reloadFeeds.push(active)
				o.notifyActive(active)
				logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
					fmt.Sprintf("profile %q reloaded", active))
				o.bus.Publish(events.Event{Kind: events.ProfileSwitched, At: time.Now(), Profile: active})
				o.emitDoctorFindings(active)
			case events.CmdSwitchProfile:
				if c.Name == active {
					continue
				}
				newClients, err := o.switchProfile(runCtx, clients, c.Name, degraded)
				if err != nil {
					// Adopt what is actually running; see switchProfile for why
					// this is normally the old set unchanged.
					clients = newClients
					o.setUnderlayClients(clients)
					logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, "",
						fmt.Sprintf("switch profile to %q failed: %v — staying on %q", c.Name, err, active))
					continue
				}
				clients = newClients
				o.setUnderlayClients(clients)
				active = c.Name
				// Restore any arbiter-Disabled adapter whose owning client is no
				// longer in the new profile (e.g. switched off a karing profile).
				o.restoreArbiterDisabledForSwitch(runCtx, active)
				switchFeeds.push(active)
				// Auto config RunBy: regenerate sing-box JSON for the new profile and
				// restart sing-box — unless the new profile renders byte-identical
				// bytes (B13.1 short-circuit, same rule as CmdReloadProfile) AND the
				// egress selector could be asserted (hot mode; a no-op in restart
				// mode): then the running instance already matches and restarting
				// would only drop routes for nothing. Manual config RunBy: profile
				// switch does not touch sing-box (its JSON is profile-agnostic).
				if o.cfg().SingBox.ConfigMode == config.SingBoxConfigModeAuto {
					if o.singBoxReloadUnchanged(singbox, active) && o.assertEgressSelector(runCtx, active) {
						logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
							"profile switch: effective sing-box config unchanged — keeping the running instance")
					} else {
						singbox, _ = o.restartSingBox(runCtx, singbox, active, degraded, "restart sing-box on profile switch")
					}
				}
				o.notifyActive(active)
				logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
					fmt.Sprintf("profile switched to %q", active))
				o.bus.Publish(events.Event{Kind: events.ProfileSwitched, At: time.Now(), Profile: active})
				// Refresh doctor findings for the new profile — bind_interface
				// coverage and per-client adapter checks may differ between
				// profiles, so the TUI panel deserves a fresh snapshot.
				o.emitDoctorFindings(active)
			}
		}
	}
}

func (o *Orchestrator) startProbeLoop(ctx context.Context, profile string) profileUpdates {
	if o.cfg() == nil || !o.cfg().Probes.Enabled {
		return nil
	}
	updates := newProfileUpdates()
	interval := o.cfg().Probes.Interval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		active := profile
		emit := func() {
			if o.uplinkOffline() {
				return // every probe would fail on the missing uplink (uplink_gate.go)
			}
			findings := probe.Run(ctx, o.cfg(), active)
			select {
			case o.bus.Events <- events.Event{Kind: events.ProbeChecked, At: time.Now(), ProbeFindings: findings}:
			default:
			}
		}
		emit()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		uw := o.newUplinkWatch()
		uplinkCh := uw.arm()
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-updates:
				if p != "" {
					active = p
				}
				emit()
			case <-ticker.C:
				emit()
			case <-uplinkCh:
				if uw.resumed() {
					emit()
				}
				uplinkCh = uw.arm()
			}
		}
	}()
	return updates
}

// singBoxReloadUnchanged reports whether a freshly-rendered effective config
// is byte-identical to the one the RUNNING sing-box loaded (B13.1). True
// only when the current activator is healthy (StateUp) — any other state
// keeps the restart path so failures retry. The on-disk effective.json
// always matches the running instance because startSingBox is the only
// writer (resolveSingBoxPath regenerates it on every start).
func (o *Orchestrator) singBoxReloadUnchanged(current activator.Activator, profile string) bool {
	if current == nil || o.cfg() == nil || o.cfg().SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		return false
	}
	if current.Observe() != activator.StateUp {
		return false
	}
	rendered, err := sbgen.RenderEffective(o.cfg(), profile, vpnconfig.Discover())
	if err != nil {
		return false // restart path surfaces the generation error
	}
	existing, err := os.ReadFile(o.cfg().SingBox.EffectivePath)
	if err != nil {
		return false
	}
	// Compare below the header: it embeds a generation timestamp, so raw
	// byte equality only ever held for same-second renders.
	return bytes.Equal(sbgen.StripHeader(rendered), sbgen.StripHeader(existing))
}

// singBoxJSONPathForValidate returns the JSON path validateSingBoxConfig
// should read. In auto config mode it's the freshly-generated effective.json
// (already written by resolveSingBoxPath). In manual config mode it's the user's
// JSON. Empty / legacy modes fall through to Config.
func (o *Orchestrator) singBoxJSONPathForValidate() string {
	if o.cfg().SingBox.ConfigMode == config.SingBoxConfigModeAuto {
		return o.cfg().SingBox.EffectivePath
	}
	return o.cfg().SingBox.Config
}

// startClients brings up every client in the active profile in parallel.
//
// Invariant — parallel start: Activator.Start is non-blocking (it spawns an
// internal goroutine and returns the degraded channel immediately). We do NOT
// wait for any client adapter/port to reach StateUp before moving on to sing-box.
// This is deliberate: run_by=user clients can stay Down indefinitely
// (waiting for the user to bring up a native GUI), and blocking on them would
// mean sing-box never starts. YAML profile order is preserved only as the order
// of Start() calls (milliseconds apart) and as the reverse-shutdown order.
// Sequential Up waits / dependency ordering (multi-hop, depends_on) is
// Deferred.
func (o *Orchestrator) startClients(ctx context.Context) ([]clientEntry, error) {
	return o.startClientsForProfile(ctx, o.cfg().DefaultProfile)
}

func (o *Orchestrator) startClientsForProfile(ctx context.Context, profile string) ([]clientEntry, error) {
	if profile == "" {
		// Legacy single-process config (no clients, no profiles): nothing to do here.
		return nil, nil
	}
	cfg := o.cfg() // one snapshot: members and their specs must agree (B119)
	members, ok := cfg.Profiles[profile]
	if !ok {
		return nil, fmt.Errorf("unknown profile %q", profile)
	}
	out := make([]clientEntry, 0, len(members))
	for _, name := range members {
		spec, ok := cfg.Clients[name]
		if !ok {
			return out, fmt.Errorf("profile %q references unknown client %q", profile, name)
		}
		a, err := o.newActivator(name, spec)
		if err != nil {
			return out, fmt.Errorf("build activator %q: %w", name, err)
		}
		deg, err := a.Start(ctx, o.log, o.bus)
		if err != nil {
			return out, fmt.Errorf("start activator %q: %w", name, err)
		}
		out = append(out, clientEntry{name: name, a: a, deg: deg, spec: spec})
	}
	return out, nil
}

// switchProfile applies the diff between the current and requested profile's
// client sets: clients no longer in the new profile are Stopped, clients newly
// introduced are constructed and Started. Clients present in both stay up
// untouched, unless a reload changed the surface they are watched by — such a
// client is stopped and built anew.
//
// The order is the rollback story. Every newly introduced activator is BUILT
// before anything running is touched, so the failures a validated config can
// still produce (a profile member without a spec, a spec the activator
// factory rejects) leave the running profile exactly as it was. Only then are
// the removed clients stopped and the new ones started. The returned slice is
// meaningful on error too: it is the set of activators actually running
// afterwards, and the caller must adopt it. Until 2026-09-27 a failed switch
// handed back the OLD slice after the removed clients had already been
// stopped, so the orchestrator kept supervising activators it had itself
// shut down.
func (o *Orchestrator) switchProfile(ctx context.Context, oldClients []clientEntry, newProfile string, degraded chan<- degradation) ([]clientEntry, error) {
	cfg := o.cfg() // one snapshot for the whole diff (B119)
	newMembers, ok := cfg.Profiles[newProfile]
	if !ok {
		return oldClients, fmt.Errorf("unknown profile %q", newProfile)
	}
	newSet := make(map[string]bool, len(newMembers))
	for _, n := range newMembers {
		newSet[n] = true
	}
	// Partition old clients → kept vs removed (preserve original order for keep).
	keep := make(map[string]clientEntry, len(oldClients))
	var removed []clientEntry
	for _, c := range oldClients {
		if newSet[c.name] && watchesTheSame(c.spec, cfg.Clients[c.name]) {
			keep[c.name] = c
		} else {
			removed = append(removed, c)
		}
	}
	// Phase 1 — build every newly introduced activator without starting it.
	// Nothing running has been touched yet, so an error here is a clean no-op
	// for the caller: the old set is still the running set.
	fresh := make(map[string]activator.Activator, len(newMembers))
	for _, name := range newMembers {
		if _, kept := keep[name]; kept {
			continue
		}
		if _, built := fresh[name]; built {
			continue
		}
		spec, ok := cfg.Clients[name]
		if !ok {
			return oldClients, fmt.Errorf("profile %q references unknown client %q", newProfile, name)
		}
		a, err := o.newActivator(name, spec)
		if err != nil {
			return oldClients, fmt.Errorf("build activator %q: %w", name, err)
		}
		fresh[name] = a
	}
	// Phase 2 — stop removed clients in reverse order of original startup.
	for i := len(removed) - 1; i >= 0; i-- {
		o.stopActivator(removed[i].a)
	}
	// Phase 3 — compose the new slice in new-profile declaration order,
	// starting the freshly built activators. Start only fails for an
	// activator that was already started, which a fresh one never is; if it
	// does, the new ones started so far are stopped again and the kept
	// clients are returned — the removed ones are down and must not be
	// reported as supervised.
	out := make([]clientEntry, 0, len(newMembers))
	seen := make(map[string]bool, len(newMembers))
	for _, name := range newMembers {
		if seen[name] {
			continue
		}
		seen[name] = true
		if existing, ok := keep[name]; ok {
			out = append(out, existing)
			continue
		}
		a := fresh[name]
		deg, err := a.Start(ctx, o.log, o.bus)
		if err != nil {
			var kept []clientEntry
			for _, c := range out {
				if _, already := keep[c.name]; already {
					kept = append(kept, c)
				} else {
					o.stopActivator(c.a)
				}
			}
			return kept, fmt.Errorf("start activator %q: %w", name, err)
		}
		ce := clientEntry{name: name, a: a, deg: deg, spec: cfg.Clients[name]}
		out = append(out, ce)
		go watchDeg(ctx, ce.name, ce.deg, degraded)
	}
	return out, nil
}

// reconnectClient serves a supervisor-initiated CmdReconnectClient
// (tunnel-health data-plane recovery). The activator decides whether it can:
// run_by=user activators do not implement activator.Reconnecter, and a client
// that is no longer Up has nothing to reconnect.
func (o *Orchestrator) reconnectClient(clients []clientEntry, c events.CmdReconnectClient) {
	idx := findClient(clients, c.Name)
	if idx < 0 {
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, c.Name,
			fmt.Sprintf("reconnect %s skipped: not in the active profile", c.Name))
		return
	}
	r, ok := clients[idx].a.(activator.Reconnecter)
	if !ok {
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, c.Name,
			fmt.Sprintf("reconnect %s skipped: its session belongs to the user (run_by=user)", c.Name))
		return
	}
	if !r.Reconnect(c.Reason) {
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, c.Name,
			fmt.Sprintf("reconnect %s skipped: not Up or a reconnect is already queued", c.Name))
	}
}

func (o *Orchestrator) restartClient(ctx context.Context, clients []clientEntry, idx int) error {
	name := clients[idx].name
	spec := o.cfg().Clients[name]
	a, err := o.newActivator(name, spec)
	if err != nil {
		return err
	}
	deg, err := a.Start(ctx, o.log, o.bus)
	if err != nil {
		return err
	}
	clients[idx] = clientEntry{name: name, a: a, deg: deg, spec: spec}
	return nil
}

// buildSingBoxActivator constructs the production sing-box activator. The
// caller (newSingBox) supplies the resolved JSON path; cleanupTUN's interface
// name is resolved at PreStart time from the orchestrator config (single
// source per mode).
func (o *Orchestrator) buildSingBoxActivator(jsonPath, profile string) activator.Activator {
	cfg := o.cfg() // one snapshot per activator build (B119)
	return activator.NewLaunchInternal(activator.LaunchParams{
		Name:            "sing-box",
		Client:          "", // global; routed to the top-level status row in the TUI
		Source:          events.SrcSingBox,
		Path:            cfg.SingBox.Path,
		Args:            []string{"run", "-c", jsonPath},
		StopSignal:      process.StopCtrlBreak,
		ShutdownTimeout: cfg.Supervisor.ShutdownTimeout,
		MaxRestarts:     cfg.Supervisor.MaxRestarts,
		RestartWindow:   cfg.Supervisor.RestartWindow,
		FrozenRetryMax:  cfg.Supervisor.FrozenRetryMax,
		// 8s (not the 5s default): sing-box's bind/config FATAL surfaces 4-7s
		// after start (PreStart TUN cleanup + config load + subsystem warmup
		// eat into the window), which straddled the old 5s boundary — exits
		// >5s missed fast-fail and bounced through the rolling window 1-3×
		// before one happened to land <5s and hold. 8s reliably catches the
		// FATAL on the first attempt → immediate "config error, holding" +
		// [o] CTA instead of wasteful restarts.
		FastFailWindow:     8 * time.Second,
		PacketLogPolicy:    cfg.SingBox.PacketLogPolicy,
		DNSLogPolicy:       cfg.SingBox.DNSLogPolicy,
		ProxyClientsByPort: o.proxyClientsByPortForProfile(profile),
		ProxyTransitionActive: func(client string, now time.Time) bool {
			if o.proxyTransitions == nil {
				return false
			}
			return o.proxyTransitions.active(client, now)
		},
		OnUpstreamReject: func(client string, at time.Time) {
			if o.upstreamRejectSink == nil {
				return
			}
			o.upstreamRejectSink(client, at)
		},
		OnUnderlayFlowFailure: func(client string, uptimeSec int64, at time.Time) {
			select {
			case o.failClosedFlowCh <- failClosedFlowFailure{client: client, uptimeSec: uptimeSec}:
			default:
			}
		},
		OnRuleSetReloadFailure: o.noteRuleSetReloadFailure,
		EgressOwner:            o.egressOwner,
		OnEgressFailure: func(f process.EgressFailure) {
			o.egressAlarm.note(f)
			if o.egressFailureObserver != nil {
				o.egressFailureObserver(f)
			}
		},
		PreStart: func(ctx context.Context) {
			cleanupTUN(ctx, o.resolveTUNInterface(), o.log, o.bus)
		},
	})
}

func (o *Orchestrator) proxyClientsByPortForProfile(profile string) map[int]string {
	if o.cfg() == nil || profile == "" {
		return nil
	}
	members := o.cfg().Profiles[profile]
	if len(members) == 0 {
		return nil
	}
	out := map[int]string{}
	for _, name := range members {
		spec, ok := o.cfg().Clients[name]
		if !ok || spec.Type != config.TypeProxy || spec.Port <= 0 {
			continue
		}
		if _, exists := out[spec.Port]; !exists {
			out[spec.Port] = name
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func (o *Orchestrator) shutdown(clients []clientEntry, singbox activator.Activator) {
	// Restore adapters the route arbiter Disabled (best-effort; never blocks
	// the rest of shutdown). Contract: graceful exit returns all adapters Up.
	rctx, rcancel := arbiterRestoreCtx()
	o.restoreArbiterDisabled(rctx)
	rcancel()
	// Tunnel sessions the pilot drives go down BEFORE sing-box (B264): their
	// underlay (the VPN server handshake and keepalives) rides sing-box to a
	// policy exit, and a session still up once the TUN is gone re-dials its
	// server over the raw uplink — the real IP the policy exit hides.
	early := shutdownBeforeSingBox(o.cfg(), clients)
	for i := len(clients) - 1; i >= 0; i-- {
		if early[i] {
			o.stopActivator(clients[i].a)
		}
	}
	// Then sing-box, so the remaining traffic stops being routed into dying
	// adapters.
	if singbox != nil {
		if o.stopActivator(singbox) {
			o.cleanupStoppedSingBoxTUN()
		}
	}
	// The other clients in reverse order of startup.
	for i := len(clients) - 1; i >= 0; i-- {
		if !early[i] {
			o.stopActivator(clients[i].a)
		}
	}
	// Non-blocking like every other bus send: shutdown() runs on the
	// <-runCtx.Done() teardown path, where the bus consumer (TUI drain in
	// ui.Run / headless drain in run.go) has already returned on the same
	// gctx cancellation. A bare blocking send here would hang forever if the
	// 64-slot buffer happened to be full at that instant — wedging orch.Run,
	// g.Wait() and the graceful Bubble Tea teardown the stop sequence relies
	// on. The Shutdown event is observation-only; dropping it is harmless.
	o.bus.Publish(events.Event{Kind: events.Shutdown, At: time.Now()})
}

func (o *Orchestrator) cleanupStoppedSingBoxTUN() {
	cleanupTUN(context.Background(), o.resolveTUNInterface(), o.log, o.bus)
}

// shutdownBeforeSingBox marks the clients whose Stop ends a VPN session the
// pilot itself holds: type=tunnel driven by the pilot (run_by=cli runs
// disconnect_args, run_by=master ends the process). A run_by=user client's
// Stop only ends the watch, and a proxy client's own upstream never rides the
// TUN, so their order is left as it was.
func shutdownBeforeSingBox(cfg *config.Config, clients []clientEntry) []bool {
	early := make([]bool, len(clients))
	if cfg == nil {
		return early
	}
	for i, c := range clients {
		spec, ok := cfg.Clients[c.name]
		if !ok || spec.Type != config.TypeTunnel {
			continue
		}
		switch spec.RunBy {
		case config.RunByCLI, config.RunByMaster:
			early[i] = true
		}
	}
	return early
}

func (o *Orchestrator) stopActivator(a activator.Activator) bool {
	if a == nil {
		return true
	}
	timeout := o.stopTimeout()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := a.Stop(ctx)
	if err != nil {
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("stop %s failed: %v", a.Name(), err))
	}
	if ctx.Err() != nil {
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("stop %s timed out after %s; continuing shutdown", a.Name(), timeout))
		return false
	}
	return err == nil
}

func (o *Orchestrator) stopTimeout() time.Duration {
	timeout := o.cfg().Supervisor.ShutdownTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return timeout + stopTimeoutPadding
}

// emitDoctorFindings runs the injected doctor (if any) and pushes a
// ConfigChecked event onto the bus.
func (o *Orchestrator) emitDoctorFindings(profile string) {
	if o.doctorRun == nil {
		return
	}
	findings := o.doctorRun(profile)
	o.bus.Publish(events.Event{Kind: events.ConfigChecked, At: time.Now(), Findings: findings})
}

func (o *Orchestrator) emitTraceURL(ctx context.Context, profile, rawURL string) {
	result := probe.TraceURL(ctx, o.cfg(), profile, rawURL)
	level := events.LvlInfo
	for _, step := range result.Steps {
		if step.Status == events.TraceStepError {
			level = events.LvlWarn
			break
		}
	}
	logger.Forward(o.log, o.bus, level, events.SrcSupervisor, "",
		fmt.Sprintf("trace url %q via %s finished with %d step(s)", result.URL, traceTargetLabel(result), len(result.Steps)))
	o.bus.Publish(events.Event{Kind: events.TraceURLChecked, At: time.Now(), TraceURL: result})
}

func traceTargetLabel(result events.TraceURLResult) string {
	if result.Client != "" {
		return result.Client
	}
	if result.Outbound != "" {
		return result.Outbound
	}
	return "unknown"
}

// degradation is one closed degradation channel on its way to the main loop.
// deg says whose: a name alone cannot tell a stopped activator from the one that
// replaced it under the same name.
type degradation struct {
	name string
	deg  <-chan struct{}
}

// watchDeg reports ch closing. The send waits for the main loop, which a
// sing-box restart can hold for many seconds: nothing repeats this signal, so
// dropping it would leave the client unwatched until the pilot restarts.
func watchDeg(ctx context.Context, name string, ch <-chan struct{}, out chan<- degradation) {
	select {
	case <-ch:
	case <-ctx.Done():
		return
	}
	select {
	case out <- degradation{name: name, deg: ch}:
	case <-ctx.Done():
	}
}

func maxProfileSize(cfg *config.Config) int {
	max := 0
	for _, members := range cfg.Profiles {
		if len(members) > max {
			max = len(members)
		}
	}
	return max
}

func findClient(clients []clientEntry, name string) int {
	for i := range clients {
		if clients[i].name == name {
			return i
		}
	}
	return -1
}
