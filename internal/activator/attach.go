package activator

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/i18n"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/process"
)

// defaultAttachWaitForUp is applied when a client has no explicit wait_for_up.
// For run_by=user we err on the generous side: auth flows (AnyConnect OTP, OpenVPN
// passphrase) take real human time, and a too-short timeout just flips the
// state to Down and confuses the user.
const defaultAttachWaitForUp = 60 * time.Second

// attachProxyRecoveryWindow absorbs short user-owned proxy listener restarts,
// such as Karing briefly dropping 127.0.0.1:<port> while switching TUN off.
var attachProxyRecoveryWindow = 15 * time.Second

// attachActivator watches (but does not run) a run_by=user VPN client. For
// tunnel clients that means polling for the adapter; for proxy clients, polling
// the local TCP port. Transitions drive client availability in the TUI.
//
// Lifecycle:
//
//	Start  → StateStarting: watcher running, no Up observed yet. After
//	         wait_for_up with no Up → StateDown (but keep watching).
//	         First Up before timeout (or later) → StateUp.
//	runtime → Up ⇆ Down transitions. Once StateUp has been reached, a later
//	         Down becomes StateDegraded and closes `degraded` so the orchestrator
//	         knows.
//	Stop  → cancel watcher goroutine.
type attachActivator struct {
	name      string
	spec      config.ClientSpec
	waitForUp time.Duration

	state    atomic.Int32
	everUp   atomic.Bool
	degraded chan struct{}
	done     chan struct{}
	cancel   context.CancelFunc

	// lastProbe is the diagnosis behind the most recent published transition of
	// a proxy client's port (nil for tunnel clients and before the first
	// probe). Written by the watcher's sink goroutine, read by the loop — hence
	// atomic.
	lastProbe atomic.Pointer[process.ProbeResult]

	// stalls / lastStallLogAt track probes that were discarded because the host
	// froze this process (process.ProbeResult.Indeterminate). lastStallLogAt is
	// unix nanos so it stays lock-free next to the sink goroutine.
	stalls         atomic.Int64
	lastStallLogAt atomic.Int64

	// log / bus are captured at Start so the watcher's sink can report a host
	// stall on its own goroutine, outside the loop's transition handling.
	log zerolog.Logger
	bus *events.Bus

	// flapSink counts drop->recover cycles that stayed inside the recovery
	// window. One flap is noise; a rate of them is the diagnosis, and only an
	// aggregator across time can say that — see proxyhealth.NoteListenerFlap.
	// nil = nobody is counting.
	flapSink func(client string, at time.Time, down time.Duration)

	stopOnce  sync.Once
	startOnce sync.Once
}

func init() {
	Factories[config.RunByUser] = newAttachActivator
}

func newAttachActivator(name string, spec config.ClientSpec, _ config.Supervisor) (Activator, error) {
	wait := spec.WaitForUp
	if wait <= 0 {
		wait = defaultAttachWaitForUp
	}
	switch spec.Type {
	case config.TypeTunnel:
		if spec.Adapter == "" {
			return nil, fmt.Errorf("run_by=user %q: adapter required for tunnel type", name)
		}
	case config.TypeProxy:
		if spec.Port <= 0 {
			return nil, fmt.Errorf("run_by=user %q: port required for proxy type", name)
		}
	default:
		return nil, fmt.Errorf("run_by=user %q: unknown type %q", name, spec.Type)
	}
	return &attachActivator{
		name:      name,
		spec:      spec,
		waitForUp: wait,
		degraded:  make(chan struct{}),
		done:      make(chan struct{}),
	}, nil
}

func (a *attachActivator) Name() string   { return a.name }
func (a *attachActivator) Observe() State { return State(a.state.Load()) }
func (a *attachActivator) Restart()       {} // user owns the process; nothing to restart

// SetListenerFlapSink wires the proxy-listener flap counter (implements
// ListenerFlapReporter). Call before Start; nil disables the reporting.
func (a *attachActivator) SetListenerFlapSink(fn func(client string, at time.Time, down time.Duration)) {
	a.flapSink = fn
}

// noteProbe records the diagnosis of a published port transition. Inconclusive
// probes are routed to noteHostStall instead of overwriting the last decisive
// diagnosis — they say nothing about the listener, and dropPhrase must not quote
// them the next time the port really fails.
func (a *attachActivator) noteProbe(r process.ProbeResult) {
	if r.Indeterminate {
		a.noteHostStall(r)
		return
	}
	a.lastProbe.Store(&r)
}

// attachStallLogInterval rate-limits the host-stall line. Measured 2026-07-30:
// ~15 stalls/hour on this box, so an unlimited line would be noise; one line per
// interval with a running count keeps the trail without drowning the log.
var attachStallLogInterval = 10 * time.Minute

// noteHostStall reports that the watcher itself was frozen, which is a statement
// about the HOST, not about the client. Without this line the correction would be
// invisible: the probe silently declines to publish and the operator sees nothing
// where they used to see (wrong) "listener dropped" lines.
func (a *attachActivator) noteHostStall(r process.ProbeResult) {
	n := a.stalls.Add(1)
	now := time.Now()
	last := a.lastStallLogAt.Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < attachStallLogInterval {
		return
	}
	a.lastStallLogAt.Store(now.UnixNano())
	if a.bus == nil {
		return
	}
	a.forward(a.log, a.bus, events.LvlWarn,
		"host stalled this watcher for %s — %s probe of %s is inconclusive, %s is NOT being treated as down (%d such stalls so far)",
		r.LateBy.Round(100*time.Millisecond), a.name, a.source(), a.name, n)
}

// probeNote renders the last probe diagnosis for a log line, or "" when there
// is none (tunnel client, or a transition that predates the first probe).
func (a *attachActivator) probeNote() string {
	if r := a.lastProbe.Load(); r != nil {
		return r.Describe()
	}
	return ""
}

// dropPhrase names what actually happened to the listener. The old copy said
// "dropped" for every failure, which merged two different incidents: a socket
// that is gone (restart the client) and a socket that still listens but stopped
// accepting within the probe timeout (a saturated core — restarting is the
// wrong reflex). See process.ProbeResult.
func (a *attachActivator) dropPhrase() string {
	r := a.lastProbe.Load()
	switch {
	case r == nil:
		return "listener stopped answering"
	case r.Refused:
		return "listener is gone (connection refused)"
	case r.TimedOut:
		return "listener stopped accepting (socket still listening)"
	default:
		return "listener stopped answering"
	}
}

func (a *attachActivator) Hint() string {
	s := State(a.state.Load())
	if s == StateUp || s == StateStarting {
		return ""
	}
	if a.spec.Hint != "" {
		return config.DisplayClientHint(a.spec.Hint)
	}
	return a.defaultHint()
}

func (a *attachActivator) defaultHint() string {
	switch a.spec.Type {
	case config.TypeTunnel:
		if a.spec.Profile != "" {
			return fmt.Sprintf(i18n.Text("Запустите %s и подключитесь к профилю %q (адаптер %q не виден).",
				"Start %s and connect to profile %q (adapter %q was not detected)."),
				a.name, a.spec.Profile, a.spec.Adapter)
		}
		return fmt.Sprintf(i18n.Text("Запустите %s (адаптер %q не виден).", "Start %s (adapter %q was not detected)."), a.name, a.spec.Adapter)
	case config.TypeProxy:
		return fmt.Sprintf(i18n.Text("Запустите %s (порт %d не отвечает).", "Start %s (port %d is not responding)."), a.name, a.spec.Port)
	}
	return fmt.Sprintf(i18n.Text("Запустите %s — адаптер или порт недоступны.", "Start %s. Its adapter or port is unavailable."), a.name)
}

func (a *attachActivator) Start(ctx context.Context, log zerolog.Logger, bus *events.Bus) (<-chan struct{}, error) {
	var started bool
	a.startOnce.Do(func() {
		runCtx, cancel := context.WithCancel(ctx)
		a.cancel = cancel
		// Captured before the loop goroutine exists, so the watcher sink can use
		// them without racing.
		a.log, a.bus = log, bus
		a.state.Store(int32(StateStarting))
		go a.loop(runCtx, log, bus)
		started = true
	})
	if !started {
		return nil, fmt.Errorf("attach activator %q already started", a.name)
	}
	return a.degraded, nil
}

func (a *attachActivator) Stop(ctx context.Context) error {
	a.stopOnce.Do(func() {
		if a.cancel != nil {
			a.cancel()
		}
	})
	select {
	case <-a.done:
	case <-ctx.Done():
	}
	return nil
}

func (a *attachActivator) loop(ctx context.Context, log zerolog.Logger, bus *events.Bus) {
	defer close(a.done)
	defer close(a.degraded)
	// Release the watcher before the orchestrator replaces this activator.
	// Stop may also cancel it; context cancellation is idempotent.
	defer a.cancel()

	linkCh := a.openWatcher(ctx)

	// Phase 1: wait for first Up until wait_for_up elapses. Timeout does NOT end
	// the activator — it just flips state to Down so the hint becomes visible.
	upDeadline := time.NewTimer(a.waitForUp)
	defer upDeadline.Stop()

phase1:
	for {
		select {
		case <-ctx.Done():
			return
		case <-upDeadline.C:
			// Only log once, and only if we haven't already seen Up.
			if !a.everUp.Load() {
				a.state.Store(int32(StateDown))
				a.emit(bus, events.ClientUnavailable)
				a.forward(log, bus, events.LvlWarn,
					"still waiting for %s — please start %s manually",
					a.source(), a.name)
			}
			break phase1
		case s, ok := <-linkCh:
			if !ok {
				return
			}
			if s == process.LinkUp {
				a.state.Store(int32(StateUp))
				a.everUp.Store(true)
				a.emit(bus, events.Running)
				a.forward(log, bus, events.LvlInfo, "%s is up (%s)", a.name, a.source())
				break phase1
			}
			// explicit Down during startup: stay Starting until deadline, no log spam
		}
	}

	// Phase 2: runtime monitoring. Up→Down after Up triggers Degraded (close chan).
	// User-owned proxy clients get a short recovery window because native GUIs can
	// briefly restart their local listener while applying an external mode change.
	// Down→Up after Down (without having seen Up) flips to Up.
	for {
		select {
		case <-ctx.Done():
			return
		case s, ok := <-linkCh:
			if !ok {
				return
			}
			switch s {
			case process.LinkUp:
				a.state.Store(int32(StateUp))
				if !a.everUp.Load() {
					a.everUp.Store(true)
					a.forward(log, bus, events.LvlInfo, "%s is up (%s)", a.name, a.source())
					a.emit(bus, events.Running)
				}
			case process.LinkDown:
				if a.everUp.Load() {
					if a.spec.Type == config.TypeProxy && a.waitForProxyRecovery(ctx, linkCh, log, bus) {
						continue
					}
					a.state.Store(int32(StateDegraded))
					a.emit(bus, events.ClientUnavailable)
					if a.spec.Type == config.TypeProxy {
						a.emitProxyDownAlert(bus)
					}
					if note := a.probeNote(); note != "" {
						a.forward(log, bus, events.LvlWarn, "%s went down (%s, %s)", a.name, a.source(), note)
					} else {
						a.forward(log, bus, events.LvlWarn, "%s went down (%s)", a.name, a.source())
					}
					return
				}
				a.state.Store(int32(StateDown))
			}
		}
	}
}

func (a *attachActivator) waitForProxyRecovery(ctx context.Context, linkCh <-chan process.LinkState, log zerolog.Logger, bus *events.Bus) bool {
	window := attachProxyRecoveryWindow
	if window <= 0 {
		return false
	}
	timer := time.NewTimer(window)
	defer timer.Stop()

	droppedAt := time.Now()
	a.forward(log, bus, events.LvlWarn, "%s proxy %s (%s); waiting up to %s for recovery",
		a.name, a.dropPhrase(), a.source(), window.Round(time.Second))

	for {
		select {
		case <-ctx.Done():
			return true
		case <-timer.C:
			return false
		case s, ok := <-linkCh:
			if !ok {
				return true
			}
			if s == process.LinkUp {
				down := time.Since(droppedAt)
				a.state.Store(int32(StateUp))
				a.noteFlap(droppedAt, down)
				a.forward(log, bus, events.LvlInfo, "%s proxy listener recovered after %s (%s, %s)",
					a.name, down.Round(time.Second), a.source(), a.probeNote())
				a.emit(bus, events.Running)
				return true
			}
		}
	}
}

// noteFlap reports one completed drop->recover cycle to the aggregator. A single
// flap is deliberately NOT an alert: the listener came back on its own and the
// recovery window absorbed it. Only the rate over hours distinguishes "a GUI
// briefly restarted its listener" from "this underlay is unstable".
func (a *attachActivator) noteFlap(at time.Time, down time.Duration) {
	if a.flapSink == nil {
		return
	}
	a.flapSink(a.name, at, down)
}

func (a *attachActivator) openWatcher(ctx context.Context) <-chan process.LinkState {
	switch a.spec.Type {
	case config.TypeTunnel:
		if a.spec.AdapterWatcher {
			return watchAdapterUpFn(ctx, a.spec.Adapter, process.DefaultWatchInterval)
		}
		return watchAdapterFn(ctx, a.spec.Adapter, process.DefaultWatchInterval)
	case config.TypeProxy:
		return watchPortDiagFn(ctx, a.spec.Port, process.DefaultWatchInterval, a.noteProbe)
	}
	// Validated in newAttachActivator; treat as fatal-but-recoverable-by-closing.
	ch := make(chan process.LinkState)
	close(ch)
	return ch
}

func (a *attachActivator) source() string {
	switch a.spec.Type {
	case config.TypeTunnel:
		return fmt.Sprintf("adapter %q", a.spec.Adapter)
	case config.TypeProxy:
		return fmt.Sprintf("port %d", a.spec.Port)
	}
	return "link"
}

func (a *attachActivator) emit(bus *events.Bus, k events.Kind) {
	bus.Publish(events.Event{Kind: k, At: time.Now(), Client: a.name})
}

func (a *attachActivator) emitProxyDownAlert(bus *events.Bus) {
	if a.spec.Type != config.TypeProxy || a.spec.Port <= 0 {
		return
	}
	name := displayClientName(a.name)
	msg, suggestion := a.proxyDownCopy(name)
	bus.Publish(events.Event{
		Kind: events.RuntimeAlert,
		At:   time.Now(),
		RuntimeAlert: events.ConfigFinding{
			Level:      1,
			Field:      "runtime.client." + a.name + ".proxy_down",
			Client:     a.name,
			Message:    msg,
			Suggestion: suggestion,
		},
	})
}

// proxyDownCopy splits the finding into INFO (what happened) and CTA (what to
// do) per .claude/rules/ui-attention.md, and picks the CTA from the probe
// diagnosis. "Enable the proxy port" is the right advice only when nothing is
// listening; a socket that listens but never accepts needs the core's own
// health looked at, and telling the user to enable an already-enabled port
// sends them looking in the wrong place.
func (a *attachActivator) proxyDownCopy(name string) (msg, suggestion string) {
	r := a.lastProbe.Load()
	if r != nil && r.TimedOut {
		return fmt.Sprintf("%s proxy port %d still listens but stopped accepting connections (no accept within %s)",
				name, a.spec.Port, shortProbeTimeout()),
			fmt.Sprintf("check %s core health (node/upstream); restart %s to reset its core if apps stay broken", name, name)
	}
	return fmt.Sprintf("%s proxy port %d is unavailable", name, a.spec.Port),
		fmt.Sprintf("%s proxy port %d is not reachable; enable %s proxy/system-proxy/rule-based port and keep TUN off",
			name, a.spec.Port, name)
}

func shortProbeTimeout() string {
	return process.DefaultDialTimeout.String()
}

func displayClientName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "Client"
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

func (a *attachActivator) forward(log zerolog.Logger, bus *events.Bus, lvl events.Level, format string, args ...any) {
	logger.Forward(log, bus, lvl, events.SrcActivator, a.name, fmt.Sprintf(format, args...))
}
