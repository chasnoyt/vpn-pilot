package activator

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/i18n"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/portconflict"
	"singbox-watchdog/internal/process"
)

// lookupPortConflictFn is a seam: production wires it to portconflict.Lookup,
// tests swap it out so handleFastFail integration can be exercised without
// touching the OS TCP table.
var lookupPortConflictFn = portconflict.Lookup

// classifyAndEnrich runs the FATAL-tail classifier and, for BindConflict
// with an extractable port, augments the detail map with pid/process from
// portconflict.Lookup. Returns the category + the final detail map ready
// to ride on events.Event.ConfigErrDetail. Pure function (modulo the
// lookupPortConflictFn seam), so unit-testable in isolation.
func classifyAndEnrich(reason string) (FastFailCategory, map[string]string) {
	cat, det := ClassifyFastFail(reason)
	detailMap := det.ToStringMap()
	// Only BindConflict benefits from PID/process enrichment. Lookup
	// failures are silently dropped: the category alone is more useful
	// than no metadata at all, and we never want a Lookup hiccup to
	// shadow the original config-error surface.
	if cat == FastFailBindConflict && det.Port > 0 {
		if l, err := lookupPortConflictFn(det.Port); err == nil {
			if detailMap == nil {
				detailMap = map[string]string{}
			}
			if l.PID != 0 {
				detailMap["pid"] = strconv.Itoa(l.PID)
			}
			if l.ProcessName != "" {
				detailMap["process"] = l.ProcessName
			}
		}
	}
	return cat, detailMap
}

// upDelay is the grace period between Runner.Run starting and the activator
// declaring StateUp when no adapter/port watcher is available (sing-box path).
// If the child exits within this window it counts as a failed attempt.
const upDelay = 500 * time.Millisecond

// defaultLaunchWaitForUp bounds how long a watcher-equipped launch activator
// waits for the first LinkUp before treating the attempt as a failure.
const defaultLaunchWaitForUp = 30 * time.Second

// defaultFastFailWindow is how soon after start an exit is treated as a
// non-recoverable config error rather than a transient runtime crash. Picked
// long enough to cover sing-box loading + parsing config + warming up its
// internal subsystems, short enough that a real runtime crash a few seconds
// in still hits the rolling-window restart path.
const defaultFastFailWindow = 5 * time.Second

// LaunchParams fully configures a launchActivator. Used both by
// NewLaunchInternal (sing-box, built by the orchestrator directly) and by the
// Factories["launch"] factory that will arrive in Stage 5 for client binaries.
type LaunchParams struct {
	Name                  string
	Client                string // tag for bus Events / LogEntries; empty for sing-box
	Source                events.Source
	Path                  string
	Args                  []string
	StopSignal            process.StopSignal
	ShutdownTimeout       time.Duration
	MaxRestarts           int
	RestartWindow         time.Duration
	FrozenRetryMax        time.Duration // supervisor.frozen_retry_max; 0 = default, negative = terminal Frozen
	PreStart              func(ctx context.Context)
	PacketLogPolicy       string
	DNSLogPolicy          string
	ProxyClientsByPort    map[int]string
	ProxyTransitionActive func(client string, now time.Time) bool
	// OnUpstreamReject forwards attributed `socks5: request rejected` lines to
	// the underlay resource watcher for correlation. nil = no sink.
	OnUpstreamReject func(client string, at time.Time)
	// OnUnderlayFlowFailure forwards attributed upstream flow failures
	// (socks5 rejects + loopback dial failures) to the fail-closed guard's
	// early-arm counter. nil = no sink.
	OnUnderlayFlowFailure func(client string, uptimeSec int64, at time.Time)
	// OnRuleSetReloadFailure forwards the tag of a local rule-set sing-box
	// could not re-read to the repair loop. nil = no sink.
	OnRuleSetReloadFailure func(tag string)
	// EgressOwner attributes failed destinations to underlay clients for the
	// egress-failure tally (process.RunnerSpec.EgressOwner). nil = none.
	EgressOwner func(host string, dnsName bool) process.EgressOwner
	// OnEgressFailure forwards every tallied failure to the outbound-failure
	// alarm (process.RunnerSpec.OnEgressFailure). nil = no sink.
	OnEgressFailure func(process.EgressFailure)
	// Hint is shown to the user when the activator enters Frozen. When empty, a
	// default is synthesized from Name.
	Hint string

	// WatcherFactory, when non-nil, supplies the authoritative Up/Down signal
	// for this client. A fresh channel is opened per attempt on the per-attempt
	// subCtx; a LinkUp transitions Starting→Up, a LinkDown after Up is treated
	// as a failure (kill runner, bump window, backoff, restart). nil means
	// fallback to the 500ms upDelay and process-liveness-only runtime watch
	// (sing-box path).
	WatcherFactory func(ctx context.Context) <-chan process.LinkState
	// WaitForUp bounds the Starting phase when WatcherFactory is set. Timeout
	// counts as a failed attempt. Ignored when WatcherFactory is nil.
	WaitForUp time.Duration

	// FastFailWindow, when > 0, treats any non-zero exit before this elapsed
	// time as a non-recoverable config error instead of a transient crash:
	// the activator emits an events.ConfigError carrying the child's recent
	// stderr/error lines, transitions to StateConfigError, and stops
	// restarting until Restart() is called. Zero disables the feature
	// (rolling-window-only legacy behaviour).
	FastFailWindow time.Duration
}

type launchActivator struct {
	params LaunchParams
	policy failurePolicy

	state     atomic.Int32
	degraded  chan struct{}
	restartCh chan struct{}
	cancel    context.CancelFunc
	done      chan struct{}
	stopOnce  sync.Once
	startOnce sync.Once

	configErrMu sync.Mutex
	configErr   string
}

// NewLaunchInternal constructs a launchActivator without going through
// Factories. Used by the orchestrator for sing-box (whose lifecycle is
// hard-wired, not driven by YAML mode). Client-facing "launch" mode arrives in
// Stage 5 by registering the same activator in Factories["launch"].
func NewLaunchInternal(params LaunchParams) Activator {
	return &launchActivator{
		params:    params,
		policy:    newFailurePolicy(params.MaxRestarts, params.RestartWindow, params.FrozenRetryMax),
		degraded:  make(chan struct{}),
		restartCh: make(chan struct{}, 1),
		done:      make(chan struct{}),
	}
}

func (a *launchActivator) Name() string { return a.params.Name }

func (a *launchActivator) Observe() State { return State(a.state.Load()) }

func (a *launchActivator) Hint() string {
	switch State(a.state.Load()) {
	case StateFrozen:
		if a.params.Hint != "" {
			return config.DisplayClientHint(a.params.Hint)
		}
		return fmt.Sprintf(i18n.Text("%s не может стабильно открыть адаптер или порт — проверьте логи и конфиг.",
			"%s cannot keep its adapter or port available. Check the logs and configuration."), a.params.Name)
	case StateConfigError:
		if reason := a.snapshotConfigErr(); reason != "" {
			return fmt.Sprintf(i18n.Text("%s не запускается — конфиг отвергнут: %s", "%s cannot start. Its configuration was rejected: %s"), a.params.Name, reason)
		}
		return fmt.Sprintf(i18n.Text("%s не запускается из-за ошибки конфига — откройте wizard [w] и проверьте параметры.",
			"%s cannot start because of a configuration error. Check its settings in Advanced Wizard [w]."), a.params.Name)
	}
	return ""
}

func (a *launchActivator) snapshotConfigErr() string {
	a.configErrMu.Lock()
	defer a.configErrMu.Unlock()
	return a.configErr
}

func (a *launchActivator) setConfigErr(reason string) {
	a.configErrMu.Lock()
	defer a.configErrMu.Unlock()
	a.configErr = reason
}

func (a *launchActivator) Start(ctx context.Context, log zerolog.Logger, bus *events.Bus) (<-chan struct{}, error) {
	var started bool
	a.startOnce.Do(func() {
		runCtx, cancel := context.WithCancel(ctx)
		a.cancel = cancel
		a.state.Store(int32(StateStarting))
		go a.loop(runCtx, log, bus)
		started = true
	})
	if !started {
		return nil, fmt.Errorf("launch activator %q already started", a.params.Name)
	}
	return a.degraded, nil
}

func (a *launchActivator) Stop(ctx context.Context) error {
	a.stopOnce.Do(func() {
		if a.cancel != nil {
			a.cancel()
		}
	})
	// Wait for the loop goroutine to unwind so the caller knows the child process
	// is actually dead before we move on (important for startup ordering in the
	// orchestrator: stop sing-box before stopping clients, etc.).
	select {
	case <-a.done:
	case <-ctx.Done():
	}
	return nil
}

// Restart nudges the loop to tear down the current Runner and start a new one
// WITHOUT bumping the rolling window. Non-blocking: if a restart is already
// pending, we drop the new one.
func (a *launchActivator) Restart() {
	select {
	case a.restartCh <- struct{}{}:
	default:
	}
}

// Reconnect implements Reconnecter for run_by=master clients: the session is
// the process, so a fresh session is a process restart. Only while Up.
func (a *launchActivator) Reconnect(reason string) bool {
	if a.Observe() != StateUp {
		return false
	}
	a.Restart()
	return true
}

func (a *launchActivator) loop(ctx context.Context, log zerolog.Logger, bus *events.Bus) {
	defer close(a.done)
	defer close(a.degraded)

outer:
	for {
		if ctx.Err() != nil {
			return
		}

		subCtx, subCancel := context.WithCancel(ctx)
		var userRestart atomic.Bool

		// Watch restartCh for this attempt; cancelling subCtx ends both Runner and
		// this watcher goroutine.
		restartWatcherDone := make(chan struct{})
		go func() {
			defer close(restartWatcherDone)
			select {
			case <-subCtx.Done():
			case <-a.restartCh:
				userRestart.Store(true)
				subCancel()
			}
		}()

		a.state.Store(int32(StateStarting))
		runner := process.NewRunner(process.RunnerSpec{
			Name:                   a.params.Name,
			Client:                 a.params.Client,
			Source:                 a.params.Source,
			Path:                   a.params.Path,
			Args:                   a.params.Args,
			StopSignal:             a.params.StopSignal,
			ShutdownTimeout:        a.params.ShutdownTimeout,
			PreStart:               a.params.PreStart,
			PacketLogPolicy:        a.params.PacketLogPolicy,
			DNSLogPolicy:           a.params.DNSLogPolicy,
			ProxyClientsByPort:     a.params.ProxyClientsByPort,
			ProxyTransitionActive:  a.params.ProxyTransitionActive,
			OnUpstreamReject:       a.params.OnUpstreamReject,
			OnUnderlayFlowFailure:  a.params.OnUnderlayFlowFailure,
			OnRuleSetReloadFailure: a.params.OnRuleSetReloadFailure,
			EgressOwner:            a.params.EgressOwner,
			OnEgressFailure:        a.params.OnEgressFailure,
			ResolvePeerProcess:     discover.LoopbackConnectorProcess,
		}, bus, log)

		startedAt := time.Now()
		runDone := make(chan error, 1)
		go func() { runDone <- runner.Run(subCtx) }()

		var linkCh <-chan process.LinkState
		if a.params.WatcherFactory != nil {
			linkCh = a.params.WatcherFactory(subCtx)
		}

		watcherMode := linkCh != nil
		waitFor := upDelay
		if watcherMode {
			waitFor = a.params.WaitForUp
			if waitFor <= 0 {
				waitFor = defaultLaunchWaitForUp
			}
		}
		upTimer := time.NewTimer(waitFor)

		// Phase 1: Starting → Up.
	phaseUp:
		for {
			select {
			case err := <-runDone:
				upTimer.Stop()
				a.handleExit(ctx, log, bus, err, userRestart.Load(), subCancel, restartWatcherDone, runner, startedAt)
				if ctx.Err() != nil {
					return
				}
				continue outer
			case <-ctx.Done():
				upTimer.Stop()
				<-runDone
				subCancel()
				<-restartWatcherDone
				return
			case <-upTimer.C:
				if watcherMode {
					// wait_for_up exceeded — kill runner, count as a failed attempt.
					subCancel()
					err := <-runDone
					if err == nil {
						err = fmt.Errorf("%s: wait_for_up %s exceeded without LinkUp",
							a.params.Name, waitFor)
					}
					a.handleExit(ctx, log, bus, err, userRestart.Load(), subCancel, restartWatcherDone, runner, startedAt)
					if ctx.Err() != nil {
						return
					}
					continue outer
				}
				a.state.Store(int32(StateUp))
				break phaseUp
			case s, ok := <-linkCh:
				if !ok {
					linkCh = nil
					continue
				}
				if s == process.LinkUp {
					upTimer.Stop()
					a.state.Store(int32(StateUp))
					a.forward(log, bus, events.LvlInfo, "%s is up", a.params.Name)
					break phaseUp
				}
				// LinkDown while Starting: keep waiting until up or timeout.
			}
		}

		// Phase 2: Up → exit / link-down / ctx.
		stable, stopStable := a.policy.stableTimer()
		for {
			select {
			case exitErr := <-runDone:
				stopStable()
				a.handleExit(ctx, log, bus, exitErr, userRestart.Load(), subCancel, restartWatcherDone, runner, startedAt)
				if ctx.Err() != nil {
					return
				}
				continue outer
			case <-ctx.Done():
				stopStable()
				<-runDone
				subCancel()
				<-restartWatcherDone
				return
			case <-stable:
				stable = nil
				a.forward(log, bus, events.LvlInfo, "%s: up for %s after frozen retry %d — back to normal restarts",
					a.params.Name, a.policy.frozen.stable, a.policy.frozen.n)
				a.policy.onStable()
			case s, ok := <-linkCh:
				if !ok {
					linkCh = nil
					continue
				}
				if s == process.LinkDown {
					stopStable()
					a.forward(log, bus, events.LvlWarn,
						"%s link went down — killing and restarting", a.params.Name)
					subCancel()
					exitErr := <-runDone
					if exitErr == nil {
						exitErr = fmt.Errorf("%s: link down while process alive", a.params.Name)
					}
					a.handleExit(ctx, log, bus, exitErr, userRestart.Load(), subCancel, restartWatcherDone, runner, startedAt)
					if ctx.Err() != nil {
						return
					}
					continue outer
				}
			}
		}
	}
}

func (a *launchActivator) handleExit(
	ctx context.Context,
	log zerolog.Logger,
	bus *events.Bus,
	exitErr error,
	userRestart bool,
	subCancel context.CancelFunc,
	restartWatcherDone <-chan struct{},
	runner *process.Runner,
	startedAt time.Time,
) {
	subCancel()
	<-restartWatcherDone

	if ctx.Err() != nil {
		return
	}

	// Fast-fail: a non-zero exit before FastFailWindow elapses almost always
	// means the child rejected its config (sing-box FATAL on parse, missing
	// adapter, etc.). Bouncing through the rolling window only spams logs
	// and delays the user seeing the actual reason. Surface it once, hold
	// in StateConfigError, and wait for an explicit Restart() after a fix.
	if !userRestart && exitErr != nil && a.params.FastFailWindow > 0 &&
		time.Since(startedAt) < a.params.FastFailWindow {
		// The config row of the failure policy: it ends a frozen series, and
		// handleFastFail holds in StateConfigError for its own manual restart.
		a.policy.onFailure(failConfig, 0, time.Now())
		a.handleFastFail(ctx, log, bus, exitErr, runner, startedAt)
		return
	}

	a.state.Store(int32(StateDegraded))
	if userRestart {
		a.policy.onUserRestart()
		a.forward(log, bus, events.LvlInfo, "restart requested")
		return
	}
	if exitErr != nil {
		a.forward(log, bus, events.LvlWarn, "%s exited: %v", a.params.Name, exitErr)
	} else {
		a.forward(log, bus, events.LvlInfo, "%s exited cleanly (unexpected — will restart)", a.params.Name)
	}

	v := a.policy.onFailure(failTransient, 0, time.Now())
	a.announce(log, bus, v)
	switch waitVerdict(ctx, a.restartCh, v, false) {
	case wakeRestart:
		a.policy.onUserRestart()
	case wakeTimer:
		if v.kind == verdictFrozen {
			a.forward(log, bus, events.LvlInfo, "%s: frozen retry %d — starting", a.params.Name, v.step)
		}
	}
}

// announce puts a verdict of the failure policy into state, events and the
// log. A launched binary has no exit-code contract, so only the transient
// rows (backoff, frozen series) reach here; the config row is handleFastFail.
func (a *launchActivator) announce(log zerolog.Logger, bus *events.Bus, v verdict) {
	switch v.kind {
	case verdictBackoff:
		a.emitRestarting(bus)
		a.forward(log, bus, events.LvlInfo, "restart in %s", v.wait.Round(100*time.Millisecond))
	case verdictFrozen:
		a.state.Store(int32(StateFrozen))
		a.emitFrozen(bus)
		count := a.policy.window.Count(time.Now())
		switch {
		case !v.auto:
			a.forward(log, bus, events.LvlError,
				"frozen: %d failures within %s — waiting for manual restart", count, a.params.RestartWindow)
		case v.entering:
			key := "[n]"
			if a.params.Client == "" { // sing-box: the routing owner row
				key = "[o]"
			}
			a.forward(log, bus, events.LvlError, "frozen: %d failures within %s — %s",
				count, a.params.RestartWindow, a.policy.frozen.note(v.wait, key))
		default:
			a.forward(log, bus, events.LvlWarn, "frozen: still failing after retry %d — next attempt in %s",
				v.step-1, v.wait)
		}
	}
}

func (a *launchActivator) emitFrozen(bus *events.Bus) {
	bus.Publish(events.Event{
		Kind:   events.Frozen,
		At:     time.Now(),
		Err:    fmt.Errorf("max restarts reached in window"),
		Client: a.params.Client,
	})
}

func (a *launchActivator) emitRestarting(bus *events.Bus) {
	bus.Publish(events.Event{
		Kind:   events.Restarting,
		At:     time.Now(),
		Client: a.params.Client,
	})
}

func (a *launchActivator) emitConfigError(bus *events.Bus, msg string) {
	a.emitConfigErrorWithCategory(bus, msg, FastFailUnknown, nil)
}

// emitConfigErrorWithCategory is the categorized variant of emitConfigError
// used by handleFastFail. The orchestrator's own ConfigError path (sbgen
// failure) still goes through emitConfigError and stays uncategorized — its
// remediation is always "fix config.yaml" and a category would be misleading.
func (a *launchActivator) emitConfigErrorWithCategory(
	bus *events.Bus,
	msg string,
	cat FastFailCategory,
	detail map[string]string,
) {
	bus.Publish(events.Event{
		Kind:              events.ConfigError,
		At:                time.Now(),
		ConfigErrMsg:      msg,
		ConfigErrCategory: string(cat),
		ConfigErrDetail:   detail,
		Client:            a.params.Client,
	})
}

// handleFastFail runs the StateConfigError branch: drain the runner's tail of
// ERROR/FATAL lines, surface the reason once on the bus, and hold until the
// user invokes Restart() (typically after fixing the config). The rolling
// window is intentionally NOT bumped — config errors should not eat restart
// budget meant for transient runtime crashes.
func (a *launchActivator) handleFastFail(
	ctx context.Context,
	log zerolog.Logger,
	bus *events.Bus,
	exitErr error,
	runner *process.Runner,
	startedAt time.Time,
) {
	tail := runner.RecentErrorLines()
	reason := strings.TrimSpace(strings.Join(tail, "\n"))
	if reason == "" && exitErr != nil {
		reason = exitErr.Error()
	}
	headline := fmt.Sprintf("%s exited %s after start", a.params.Name,
		time.Since(startedAt).Round(time.Millisecond))
	full := headline
	if reason != "" {
		full = headline + ": " + reason
	}

	a.setConfigErr(reason)
	a.state.Store(int32(StateConfigError))

	// Classify the FATAL tail so the UI can show a more specific attention
	// text (and the orchestrator could one day act on it). Unknown is OK —
	// it falls back to the legacy "fix config.yaml" rendering.
	cat, detailMap := classifyAndEnrich(reason)
	a.emitConfigErrorWithCategory(bus, full, cat, detailMap)
	a.forward(log, bus, events.LvlError,
		"%s — config error, holding for manual restart", full)

	select {
	case <-ctx.Done():
		return
	case <-a.restartCh:
		// User asked for a retry. Clear the latched reason so the next attempt
		// starts from a clean state; if the same fast-fail repeats we'll
		// re-populate it.
		a.setConfigErr("")
	}
}

func (a *launchActivator) forward(log zerolog.Logger, bus *events.Bus, lvl events.Level, format string, args ...any) {
	logger.Forward(log, bus, lvl, events.SrcActivator, a.params.Client, fmt.Sprintf(format, args...))
}

func init() {
	Factories[config.RunByMaster] = newLaunchActivator
}

// Seams for tests: the watcher constructors are swappable so tests can
// observe which layer was chosen (layer 1 vs layer 2) without spinning up
// a real adapter.
var (
	watchAdapterFn   = process.WatchAdapter
	watchAdapterUpFn = process.WatchAdapterUp
	watchPortFn      = process.WatchPort
	// watchPortDiagFn is the same watcher plus the per-transition diagnosis
	// (refused vs. stalled vs. latency). Used by the attach activator, whose
	// transitions are read by a human in the log and the attention pane.
	watchPortDiagFn = process.WatchPortDiag
)

// newLaunchActivator projects a ClientSpec into LaunchParams. Tunnel clients
// get a WatchAdapter factory, proxy clients get a WatchPort factory; both
// sources provide the authoritative Up signal for the activator.
func newLaunchActivator(name string, spec config.ClientSpec, defaults config.Supervisor) (Activator, error) {
	if spec.Path == "" {
		return nil, fmt.Errorf("launch %q: path is required", name)
	}

	stopSignal := process.StopCtrlBreak
	if spec.Stop == config.StopKill {
		stopSignal = process.StopKill
	}

	shutdownTO := spec.ShutdownTimeout
	if shutdownTO <= 0 {
		shutdownTO = defaults.ShutdownTimeout
	}

	waitForUp := spec.WaitForUp
	if waitForUp <= 0 {
		waitForUp = defaultLaunchWaitForUp
	}

	var watcherFactory func(ctx context.Context) <-chan process.LinkState
	switch spec.Type {
	case config.TypeTunnel:
		if spec.Adapter == "" {
			return nil, fmt.Errorf("launch %q: adapter required for tunnel type", name)
		}
		adapter := spec.Adapter
		useOpUp := spec.AdapterWatcher
		watcherFactory = func(ctx context.Context) <-chan process.LinkState {
			if useOpUp {
				return watchAdapterUpFn(ctx, adapter, process.DefaultWatchInterval)
			}
			return watchAdapterFn(ctx, adapter, process.DefaultWatchInterval)
		}
	case config.TypeProxy:
		if spec.Port <= 0 {
			return nil, fmt.Errorf("launch %q: port required for proxy type", name)
		}
		port := spec.Port
		watcherFactory = func(ctx context.Context) <-chan process.LinkState {
			return watchPortFn(ctx, port, process.DefaultWatchInterval)
		}
	default:
		return nil, fmt.Errorf("launch %q: unknown type %q", name, spec.Type)
	}

	return NewLaunchInternal(LaunchParams{
		Name:            name,
		Client:          name,
		Source:          events.SrcActivator,
		Path:            spec.Path,
		Args:            spec.Args,
		StopSignal:      stopSignal,
		ShutdownTimeout: shutdownTO,
		MaxRestarts:     defaults.MaxRestarts,
		RestartWindow:   defaults.RestartWindow,
		FrozenRetryMax:  defaults.FrozenRetryMax,
		FastFailWindow:  defaultFastFailWindow,
		Hint:            spec.Hint,
		WatcherFactory:  watcherFactory,
		WaitForUp:       waitForUp,
	}), nil
}
