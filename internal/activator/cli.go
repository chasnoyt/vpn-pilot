package activator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/i18n"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/process"
)

const (
	defaultCLIWaitForUp          = 30 * time.Second
	defaultCLIConnectTimeout     = 30 * time.Second
	defaultCLIDisconnectTimeout  = 10 * time.Second
	defaultCLIScannerBufferLimit = 1024 * 1024
)

// cliResetTimeout bounds the session-drop command of a reconnect. Longer than
// the shutdown disconnect: measured 2026-11-02, `vpncli disconnect` of a live
// Cisco session took ~11 s before the adapter went down, and a reset cut short
// leaves the old session up — the connect that follows then sees it and does
// nothing.
var cliResetTimeout = 60 * time.Second

// cliConnectTimeout bounds one connect command (defaultCLIConnectTimeout;
// tests shorten it).
var cliConnectTimeout = defaultCLIConnectTimeout

// cliActivator drives a VPN client through a short-lived CLI command.
// The command's exit status only tells us whether connect/disconnect was
// accepted; client availability still comes from the adapter/port watcher.
type cliActivator struct {
	name       string
	spec       config.ClientSpec
	waitForUp  time.Duration
	runConnect func(context.Context, string, []string, time.Duration, zerolog.Logger, *events.Bus, string) (cliResult, error)

	policy        failurePolicy
	restartWindow time.Duration
	// hold is the needs-user alert of a hold verdict (exit 77/78) while it
	// stands; Hint reads it from other goroutines.
	hold atomic.Pointer[events.ConfigFinding]

	state     atomic.Int32
	degraded  chan struct{}
	restartCh chan struct{}
	// reconnectCh carries a supervisor-initiated reconnect (Reconnecter). Read
	// only while Up (watchRuntime); a request left over from an earlier Up is
	// drained before the next connect.
	reconnectCh chan string
	cancel      context.CancelFunc
	done        chan struct{}
	stopOnce    sync.Once
	startOnce   sync.Once
}

func init() {
	Factories[config.RunByCLI] = newCLIActivator
}

func newCLIActivator(name string, spec config.ClientSpec, defaults config.Supervisor) (Activator, error) {
	if spec.CLI == "" {
		return nil, fmt.Errorf("cli %q: cli is required", name)
	}
	if len(spec.ConnectArgs) == 0 {
		return nil, fmt.Errorf("cli %q: connect_args is required", name)
	}
	switch spec.Type {
	case config.TypeTunnel:
		if spec.Adapter == "" {
			return nil, fmt.Errorf("cli %q: adapter required for tunnel type", name)
		}
	case config.TypeProxy:
		if spec.Port <= 0 {
			return nil, fmt.Errorf("cli %q: port required for proxy type", name)
		}
	default:
		return nil, fmt.Errorf("cli %q: unknown type %q", name, spec.Type)
	}

	wait := spec.WaitForUp
	if wait <= 0 {
		wait = defaultCLIWaitForUp
	}

	return &cliActivator{
		name:          name,
		spec:          spec,
		waitForUp:     wait,
		runConnect:    runCLI,
		policy:        newFailurePolicy(defaults.MaxRestarts, defaults.RestartWindow, defaults.FrozenRetryMax),
		restartWindow: defaults.RestartWindow,
		degraded:      make(chan struct{}),
		restartCh:     make(chan struct{}, 1),
		reconnectCh:   make(chan string, 1),
		done:          make(chan struct{}),
	}, nil
}

func (a *cliActivator) Name() string { return a.name }

func (a *cliActivator) Observe() State { return State(a.state.Load()) }

func (a *cliActivator) Hint() string {
	switch State(a.state.Load()) {
	case StateStarting, StateUp:
		return ""
	case StateFrozen:
		if h := a.hold.Load(); h != nil {
			return h.Suggestion
		}
		if a.spec.Hint != "" {
			return config.DisplayClientHint(a.spec.Hint)
		}
		return fmt.Sprintf(i18n.Text("CLI-подключение %s не удалось несколько раз подряд. Проверьте сохранённые учётные данные или подключите клиент вручную.",
			"Several attempts to connect %s from the command line failed. Check the saved credentials or connect the client manually."), a.name)
	case StateDegraded, StateDown:
		return config.DisplayClientHint(a.spec.Hint)
	}
	return ""
}

func (a *cliActivator) Start(ctx context.Context, log zerolog.Logger, bus *events.Bus) (<-chan struct{}, error) {
	var started bool
	a.startOnce.Do(func() {
		runCtx, cancel := context.WithCancel(ctx)
		a.cancel = cancel
		a.state.Store(int32(StateStarting))
		go a.loop(runCtx, log, bus)
		started = true
	})
	if !started {
		return nil, fmt.Errorf("cli activator %q already started", a.name)
	}
	return a.degraded, nil
}

func (a *cliActivator) Stop(ctx context.Context) error {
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

func (a *cliActivator) Restart() {
	select {
	case a.restartCh <- struct{}{}:
	default:
	}
}

// Reconnect implements Reconnecter: while the client is Up, queue one
// session drop (reconnect_args / disconnect_args) followed by a fresh connect.
func (a *cliActivator) Reconnect(reason string) bool {
	if State(a.state.Load()) != StateUp {
		return false
	}
	select {
	case a.reconnectCh <- reason:
		return true
	default:
		return false // one is already queued
	}
}

func (a *cliActivator) loop(ctx context.Context, log zerolog.Logger, bus *events.Bus) {
	defer close(a.done)
	defer close(a.degraded)
	defer a.disconnect(log, bus)

	for {
		if ctx.Err() != nil {
			return
		}

		if !a.awaitUplink(ctx, log, bus) {
			return
		}
		if !a.awaitRouting(ctx, log, bus) {
			return
		}
		if !a.runAttempt(ctx, log, bus) {
			return
		}
	}
}

// announce puts a verdict of the failure policy into state, events and the
// log, before the loop waits it out.
func (a *cliActivator) announce(log zerolog.Logger, bus *events.Bus, v verdict) {
	switch v.kind {
	case verdictBackoff:
		a.emitRestarting(bus)
		a.forward(log, bus, events.LvlInfo, "CLI reconnect in %s", v.wait.Round(100*time.Millisecond))
	case verdictThrottled:
		a.emitRestarting(bus)
		a.forward(log, bus, events.LvlInfo,
			"%s: the client tool declined to try now (exit %d) — next attempt in %s, not counted toward the restart window",
			a.name, ExitThrottled, v.wait.Round(time.Second))
	case verdictFrozen:
		a.state.Store(int32(StateFrozen))
		a.emitFrozen(bus, fmt.Errorf("max CLI failures reached in window"))
		count := a.policy.window.Count(time.Now())
		switch {
		case !v.auto:
			a.forward(log, bus, events.LvlError,
				"frozen: %d CLI failures within %s — waiting for manual restart", count, a.restartWindow)
		case v.entering:
			a.forward(log, bus, events.LvlError, "frozen: %d CLI failures within %s — %s",
				count, a.restartWindow, a.policy.frozen.note(v.wait, "[n]"))
		default:
			a.forward(log, bus, events.LvlWarn, "frozen: still failing after retry %d — next attempt in %s",
				v.step-1, v.wait)
		}
	case verdictHold:
		f := needsUserFinding(a.name, v.class)
		a.hold.Store(&f)
		a.state.Store(int32(StateFrozen))
		a.emitFrozen(bus, fmt.Errorf("%s", f.Message))
		a.publishAlert(log, bus, f)
	}
}

// userRestarted applies a manual restart to the failure policy: it ends a
// frozen series and lifts a hold (clearing its alert).
func (a *cliActivator) userRestarted(log zerolog.Logger, bus *events.Bus) {
	a.policy.onUserRestart()
	if f := a.hold.Swap(nil); f != nil {
		cleared := *f
		cleared.Level = events.SevInfo
		a.publishAlert(log, bus, cleared)
	}
}

func (a *cliActivator) publishAlert(log zerolog.Logger, bus *events.Bus, f events.ConfigFinding) {
	if bus == nil {
		lvl := events.LvlInfo
		if f.Level >= events.SevWarn {
			lvl = events.LvlError
		}
		forwardCLI(log, nil, lvl, a.name, f.Message)
		return
	}
	bus.Publish(events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: f})
	logger.ForwardRuntimeAlert(log, bus, f)
}

// awaitUplink parks the loop while the net gate reports no internet uplink:
// a connect attempt cannot succeed then, and each one spawns a shell. It
// returns false only when ctx ends; the uplink's return, a user restart or
// the heartbeat release it.
func (a *cliActivator) awaitUplink(ctx context.Context, log zerolog.Logger, bus *events.Bus) bool {
	changed := netGateChanged()
	if !netGateOffline() {
		return true
	}
	a.state.Store(int32(StateDegraded))
	a.emit(bus, events.ClientUnavailable, fmt.Errorf("%s: paused — no internet uplink", a.name))
	a.forward(log, bus, events.LvlInfo,
		"%s: no internet uplink — connect attempts paused until it returns (one attempt every %s meanwhile)",
		a.name, cliOfflineHeartbeat)
	heartbeat := time.NewTimer(cliOfflineHeartbeat)
	defer heartbeat.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-a.restartCh:
			a.userRestarted(log, bus)
			a.forward(log, bus, events.LvlInfo, "%s: restart requested — connecting despite the missing uplink", a.name)
			return true
		case <-heartbeat.C:
			a.forward(log, bus, events.LvlInfo, "%s: still no internet uplink — heartbeat attempt", a.name)
			return true
		case <-changed:
			changed = netGateChanged()
			if !netGateOffline() {
				a.forward(log, bus, events.LvlInfo, "%s: internet uplink is back — connecting now", a.name)
				return true
			}
		}
	}
}

// awaitRouting holds a connect attempt until the routing owner runs (see
// RoutingGate), at most cliRoutingWait. It returns false only when ctx ends;
// readiness, the cap or a user restart release it.
func (a *cliActivator) awaitRouting(ctx context.Context, log zerolog.Logger, bus *events.Bus) bool {
	if routingReady() {
		return true
	}
	a.forward(log, bus, events.LvlInfo,
		"%s: waiting for sing-box to run before connecting (at most %s)", a.name, cliRoutingWait)
	started := time.Now()
	limit := time.NewTimer(cliRoutingWait)
	defer limit.Stop()
	poll := time.NewTicker(cliRoutingPoll)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-a.restartCh:
			a.userRestarted(log, bus)
			a.forward(log, bus, events.LvlInfo, "%s: restart requested — connecting without waiting for sing-box", a.name)
			return true
		case <-limit.C:
			a.forward(log, bus, events.LvlWarn,
				"%s: sing-box still not running after %s — connecting anyway", a.name, cliRoutingWait)
			return true
		case <-poll.C:
			if routingReady() {
				a.forward(log, bus, events.LvlInfo, "%s: sing-box is running (waited %s) — connecting",
					a.name, time.Since(started).Round(100*time.Millisecond))
				return true
			}
		}
	}
}

func (a *cliActivator) runAttempt(ctx context.Context, log zerolog.Logger, bus *events.Bus) bool {
	subCtx, subCancel := context.WithCancel(ctx)
	var userRestart atomic.Bool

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

	// A reconnect asked for during an earlier Up was either served or is
	// stale: this attempt builds a fresh session anyway.
	select {
	case <-a.reconnectCh:
	default:
	}

	a.state.Store(int32(StateStarting))
	a.emit(bus, events.Starting, nil)
	linkCh := a.openWatcher(subCtx)

	args := expandArgs(a.spec.ConnectArgs, a.spec.Profile)
	a.forward(log, bus, events.LvlInfo, "running CLI connect: %s", a.spec.CLI)
	res, err := a.runConnect(subCtx, a.spec.CLI, args, cliConnectTimeout, log, bus, a.name)
	if err != nil {
		return a.handleAttemptFailure(ctx, log, bus, err, classifyCLIExit(err), res.retryAfter,
			userRestart.Load(), subCancel, restartWatcherDone)
	}
	if userRestart.Load() {
		return a.handleAttemptFailure(ctx, log, bus, fmt.Errorf("%s: restart requested", a.name), failTransient, 0,
			true, subCancel, restartWatcherDone)
	}

	upTimer := time.NewTimer(a.waitForUp)
	defer upTimer.Stop()

	for {
		select {
		case <-ctx.Done():
			subCancel()
			<-restartWatcherDone
			return false
		case <-subCtx.Done():
			return a.handleAttemptFailure(ctx, log, bus, fmt.Errorf("%s: restart requested", a.name), failTransient, 0, userRestart.Load(), subCancel, restartWatcherDone)
		case <-upTimer.C:
			return a.handleAttemptFailure(ctx, log, bus,
				fmt.Errorf("%s: wait_for_up %s exceeded without LinkUp", a.name, a.waitForUp),
				failTransient, 0, userRestart.Load(), subCancel, restartWatcherDone)
		case s, ok := <-linkCh:
			if !ok {
				linkCh = nil
				continue
			}
			if s == process.LinkUp {
				a.state.Store(int32(StateUp))
				a.emit(bus, events.Running, nil)
				a.forward(log, bus, events.LvlInfo, "%s is up", a.name)
				return a.watchRuntime(ctx, subCtx, subCancel, restartWatcherDone, &userRestart, linkCh, log, bus)
			}
		}
	}
}

func (a *cliActivator) watchRuntime(
	ctx context.Context,
	subCtx context.Context,
	subCancel context.CancelFunc,
	restartWatcherDone <-chan struct{},
	userRestart *atomic.Bool,
	linkCh <-chan process.LinkState,
	log zerolog.Logger,
	bus *events.Bus,
) bool {
	stable, stopStable := a.policy.stableTimer()
	defer stopStable()
	for {
		select {
		case <-ctx.Done():
			subCancel()
			<-restartWatcherDone
			return false
		case <-subCtx.Done():
			if userRestart.Load() {
				// [n] on an Up client: the connect tools exit 0 on a live
				// session ("already connected"), so without dropping it first
				// a restart reconnects nothing (2026-11-02, Cisco).
				a.state.Store(int32(StateDegraded))
				a.reset(log, bus)
			}
			return a.handleAttemptFailure(ctx, log, bus, fmt.Errorf("%s: restart requested", a.name), failTransient, 0, userRestart.Load(), subCancel, restartWatcherDone)
		case reason := <-a.reconnectCh:
			return a.reconnect(ctx, log, bus, reason, subCancel, restartWatcherDone)
		case <-stable:
			stable = nil
			a.forward(log, bus, events.LvlInfo, "%s: up for %s after frozen retry %d — back to normal reconnects",
				a.name, a.policy.frozen.stable, a.policy.frozen.n)
			a.policy.onStable()
		case s, ok := <-linkCh:
			if !ok {
				linkCh = nil
				continue
			}
			if s == process.LinkDown {
				return a.handleAttemptFailure(ctx, log, bus,
					fmt.Errorf("%s: link down", a.name),
					failTransient, 0, userRestart.Load(), subCancel, restartWatcherDone)
			}
		}
	}
}

func (a *cliActivator) handleAttemptFailure(
	ctx context.Context,
	log zerolog.Logger,
	bus *events.Bus,
	err error,
	class failureClass,
	retryAfter time.Duration,
	userRestart bool,
	subCancel context.CancelFunc,
	restartWatcherDone <-chan struct{},
) bool {
	subCancel()
	<-restartWatcherDone

	if ctx.Err() != nil {
		return false
	}

	a.state.Store(int32(StateDegraded))
	a.emit(bus, events.ClientUnavailable, err)

	if userRestart {
		a.userRestarted(log, bus)
		a.forward(log, bus, events.LvlInfo, "restart requested")
		return true
	}

	a.forward(log, bus, events.LvlWarn, "%s CLI attempt failed: %v", a.name, err)
	// Only transient failures are inconclusive offline. A tool's explicit
	// hold or retry-after still applies when the uplink returns.
	if class == failTransient && netGateOffline() {
		a.forward(log, bus, events.LvlInfo, "%s: failed without an internet uplink — not counted toward the restart window", a.name)
		return true
	}

	v := a.policy.onFailure(class, retryAfter, time.Now())
	a.announce(log, bus, v)
	switch waitVerdict(ctx, a.restartCh, v, true) {
	case wakeDone:
		return false
	case wakeRestart:
		a.userRestarted(log, bus)
	case wakeTimer:
		if v.kind == verdictFrozen {
			a.forward(log, bus, events.LvlInfo, "%s: frozen retry %d — connecting", a.name, v.step)
		}
	}
	return true
}

// reconnect serves a supervisor-initiated Reconnect: drop the live session,
// then let the loop connect again at once. It is not a failure (nothing is
// counted toward the restart window or the frozen series) and not a user
// restart (a hold stays a hold) — the caller rate-limits its own requests.
func (a *cliActivator) reconnect(
	ctx context.Context,
	log zerolog.Logger,
	bus *events.Bus,
	reason string,
	subCancel context.CancelFunc,
	restartWatcherDone <-chan struct{},
) bool {
	subCancel()
	<-restartWatcherDone
	if ctx.Err() != nil {
		return false
	}
	a.state.Store(int32(StateDegraded))
	err := fmt.Errorf("%s: reconnecting — %s", a.name, reason)
	a.emit(bus, events.ClientUnavailable, err)
	a.forward(log, bus, events.LvlWarn, "%s: reconnecting — %s", a.name, reason)
	a.reset(log, bus)
	return ctx.Err() == nil
}

// reset drops the live session: reconnect_args when configured (clients whose
// disconnect_args only release them and keep the session), else
// disconnect_args. Without either there is nothing to drop with and the
// following connect may find the session still up.
func (a *cliActivator) reset(log zerolog.Logger, bus *events.Bus) {
	argv := a.spec.ReconnectArgs
	which := "reconnect_args"
	if len(argv) == 0 {
		argv, which = a.spec.DisconnectArgs, "disconnect_args"
	}
	if len(argv) == 0 {
		a.forward(log, bus, events.LvlWarn,
			"%s: no reconnect_args or disconnect_args — connecting over the live session, which the client tool may ignore", a.name)
		return
	}
	a.forward(log, bus, events.LvlInfo, "running CLI session drop (%s): %s", which, a.spec.CLI)
	if _, err := runCLI(context.Background(), a.spec.CLI, expandArgs(argv, a.spec.Profile), cliResetTimeout, log, bus, a.name); err != nil {
		a.forward(log, bus, events.LvlWarn, "%s CLI session drop failed: %v", a.name, err)
	}
}

func (a *cliActivator) disconnect(log zerolog.Logger, bus *events.Bus) {
	if len(a.spec.DisconnectArgs) == 0 {
		return
	}
	args := expandArgs(a.spec.DisconnectArgs, a.spec.Profile)
	a.forward(log, bus, events.LvlInfo, "running CLI disconnect: %s", a.spec.CLI)
	ctx := context.Background()
	if _, err := runCLI(ctx, a.spec.CLI, args, defaultCLIDisconnectTimeout, log, bus, a.name); err != nil {
		a.forward(log, bus, events.LvlWarn, "%s CLI disconnect failed: %v", a.name, err)
	}
}

func (a *cliActivator) openWatcher(ctx context.Context) <-chan process.LinkState {
	switch a.spec.Type {
	case config.TypeTunnel:
		if a.spec.AdapterWatcher {
			return watchAdapterUpFn(ctx, a.spec.Adapter, process.DefaultWatchInterval)
		}
		return watchAdapterFn(ctx, a.spec.Adapter, process.DefaultWatchInterval)
	case config.TypeProxy:
		return watchPortFn(ctx, a.spec.Port, process.DefaultWatchInterval)
	}
	ch := make(chan process.LinkState)
	close(ch)
	return ch
}

// cliOutputGrace bounds how long runCLI waits for a command's output after the
// command itself exited: a detached child it started may inherit the pipes and
// hold them open for its whole life (the Cisco tool's hidden worker).
var cliOutputGrace = 2 * time.Second

// cliResult is what runCLI learned from a command besides its exit status.
type cliResult struct {
	retryAfter time.Duration // last "retry-after=<sec>" line (the throttled contract); 0 = none
}

func runCLI(
	ctx context.Context,
	bin string,
	args []string,
	timeout time.Duration,
	log zerolog.Logger,
	bus *events.Bus,
	client string,
) (cliResult, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		mu  sync.Mutex
		res cliResult
	)
	sink := func(lvl events.Level) *cliLineWriter {
		return &cliLineWriter{emit: func(line string) {
			if d, ok := parseRetryAfter(line); ok {
				if d < minRetryAfter {
					d = minRetryAfter
				}
				mu.Lock()
				res.retryAfter = d
				mu.Unlock()
			}
			forwardCLI(log, bus, lvl, client, line)
		}}
	}
	stdout, stderr := sink(events.LvlInfo), sink(events.LvlWarn)

	// Writers instead of StdoutPipe: Wait then returns only after the output
	// is copied (bounded by WaitDelay), so the line that carries retry-after
	// cannot be lost to a pipe Wait closed under a reader still draining it.
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Stdout, cmd.Stderr = stdout, stderr
	cmd.WaitDelay = cliOutputGrace
	if err := cmd.Start(); err != nil {
		return cliResult{}, fmt.Errorf("start %s: %w", bin, err)
	}
	// boundedexec, not cmd.Wait: Wait returns only once the process exits, and
	// on 2026-11-12 a killed connect helper never did — this goroutine (the
	// whole activator loop) sat in Wait for 27 h with no retry and no log.
	err := boundedexec.Wait(cctx, cmd)
	stdout.flush()
	stderr.flush()

	mu.Lock()
	out := res
	mu.Unlock()
	var abandoned *boundedexec.AbandonedError
	if errors.As(err, &abandoned) {
		if cctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
			return out, fmt.Errorf("%s timed out after %s; %w", bin, timeout, err)
		}
		return out, err
	}
	if cctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("%s timed out after %s", bin, timeout)
	}
	if errors.Is(err, exec.ErrWaitDelay) {
		// The command exited 0; only a child it left running held the output open.
		err = nil
	}
	return out, err
}

// cliLineWriter turns a command's output stream into log lines. exec copies
// each stream from one goroutine; the mutex only guards flush against a copy
// that outlived WaitDelay.
type cliLineWriter struct {
	mu   sync.Mutex
	buf  []byte
	emit func(string)
}

func (w *cliLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.buf = append(w.buf, p...)
	var lines []string
	for {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		lines = append(lines, strings.TrimSuffix(string(w.buf[:i]), "\r"))
		w.buf = w.buf[i+1:]
	}
	if len(w.buf) > defaultCLIScannerBufferLimit {
		lines = append(lines, string(w.buf))
		w.buf = nil
	}
	w.mu.Unlock()
	for _, l := range lines {
		w.emit(l)
	}
	return len(p), nil
}

// flush emits a last line that had no newline.
func (w *cliLineWriter) flush() {
	w.mu.Lock()
	rest := strings.TrimSuffix(string(w.buf), "\r")
	w.buf = nil
	w.mu.Unlock()
	if rest != "" {
		w.emit(rest)
	}
}

func (a *cliActivator) emit(bus *events.Bus, k events.Kind, err error) {
	if bus == nil {
		return
	}
	bus.Publish(events.Event{Kind: k, At: time.Now(), Err: err, Client: a.name})
}

func (a *cliActivator) emitFrozen(bus *events.Bus, reason error) {
	if bus == nil {
		return
	}
	bus.Publish(events.Event{
		Kind:   events.Frozen,
		At:     time.Now(),
		Err:    reason,
		Client: a.name,
	})
}

func (a *cliActivator) emitRestarting(bus *events.Bus) {
	if bus == nil {
		return
	}
	bus.Publish(events.Event{Kind: events.Restarting, At: time.Now(), Client: a.name})
}

func (a *cliActivator) forward(log zerolog.Logger, bus *events.Bus, lvl events.Level, format string, args ...any) {
	forwardCLI(log, bus, lvl, a.name, fmt.Sprintf(format, args...))
}

func forwardCLI(log zerolog.Logger, bus *events.Bus, lvl events.Level, client, msg string) {
	if bus != nil {
		logger.Forward(log, bus, lvl, events.SrcActivator, client, msg)
		return
	}
	switch lvl {
	case events.LvlDebug:
		log.Debug().Msg(msg)
	case events.LvlInfo:
		log.Info().Msg(msg)
	case events.LvlWarn:
		log.Warn().Msg(msg)
	case events.LvlError:
		log.Error().Msg(msg)
	}
}
