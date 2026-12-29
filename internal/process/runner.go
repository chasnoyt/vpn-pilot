package process

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

const forceKillWaitTimeout = 5 * time.Second
const runtimeAlertInterval = 30 * time.Second
const runtimeAlertLevelWarn = 1

// errorTailCap caps how many recent ERROR/FATAL/WARN lines Runner keeps for
// fast-fail diagnostics drained from the child's stderr.
const errorTailCap = 16

// pipeLogsDrainTimeout bounds the wait for stdout/stderr scanner goroutines
// to flush after the child exits. cmd.Wait returns as soon as the child is
// reaped, but the pipe goroutines may still have a few buffered lines —
// notably the FATAL prefix that explains why the child died. We let them
// drain so RecentErrorLines is populated before Run returns.
const pipeLogsDrainTimeout = 250 * time.Millisecond

// StopSignal selects how Runner asks the child to exit.
type StopSignal int

const (
	// StopCtrlBreak sends CTRL_BREAK_EVENT to the child's process group on
	// Windows, then escalates to Kill after ShutdownTimeout. Required for
	// sing-box so its TUN teardown defers run.
	StopCtrlBreak StopSignal = iota
	// StopKill skips the graceful signal and calls Process.Kill directly. For
	// GUI clients that don't cooperate with CTRL_BREAK (v2rayN, AnyConnect tray).
	StopKill
)

// RunnerSpec fully describes one child-process invocation. Runner is one-shot:
// it does NOT restart on its own. Restart / backoff / freeze policy is the
// caller's (Activator's) responsibility.
type RunnerSpec struct {
	// Name is a short human-readable identifier used in lifecycle log lines
	// (e.g. "sing-box", "ov-home").
	Name string
	// Client tags emitted Events and LogEntries with a per-client key so the TUI
	// can attribute them to a row. Empty for global/supervisor events.
	Client string
	// Source classifies piped stdout/stderr lines from this process.
	// Runner's own lifecycle log lines always use events.SrcSupervisor.
	Source events.Source

	Path string
	Args []string
	Env  []string
	Dir  string

	// StopSignal selects graceful-stop strategy. Default: StopCtrlBreak.
	StopSignal StopSignal
	// ShutdownTimeout is how long to wait after StopCtrlBreak before escalating
	// to a process-tree kill.
	// Ignored when StopSignal == StopKill. Required > 0.
	ShutdownTimeout time.Duration

	// PreStart runs before cmd.Start(). Use for per-start prep like TUN cleanup.
	// Errors are the hook's responsibility to log; Runner does not fail the start on them.
	PreStart func(ctx context.Context)

	// PacketLogPolicy controls high-volume sing-box packet connection logs.
	// Empty defaults to drop.
	PacketLogPolicy string
	// DNSLogPolicy controls high-volume sing-box DNS trace logs.
	// Empty defaults to drop.
	DNSLogPolicy string
	// ProxyClientsByPort maps local loopback proxy ports used by sing-box
	// outbounds back to configured client names. It is used only to turn
	// runtime sing-box errors into targeted user actions.
	ProxyClientsByPort map[int]string
	// ProxyTransitionActive reports whether a proxy client is inside a short
	// native-client reconfiguration window, for example while Karing is turning
	// its own TUN off and briefly restarting the local proxy listener.
	ProxyTransitionActive func(client string, now time.Time) bool
	// ResolvePeerProcess best-effort attributes a loopback handshake-mismatch
	// connector (its ephemeral source port) to an owning process, for the
	// "Proxy handshake errors" panel. nil = no attribution.
	ResolvePeerProcess func(sourcePort, destPort int) (string, int)
	// OnUpstreamReject reports one `socks5: request rejected` line attributed to
	// an underlay proxy client. It feeds proxyhealth, which correlates the
	// rejection stream with that client's resource counters — a leaking core
	// that is also refusing connections is one diagnosis, not two symptoms.
	// nil = no correlation sink (tests, non-sing-box runners).
	OnUpstreamReject func(client string, at time.Time)
	// OnUnderlayFlowFailure reports one upstream flow failure attributed to
	// an underlay proxy client — a socks5 reject OR a loopback dial failure
	// to the client's port (refused, connectex timeout). It feeds the
	// fail-closed guard's early-arm burst counter. uptimeSec is the [NNNNN]
	// uptime stamp sing-box printed on the line (-1 when absent) — the
	// burst window is measured in that clock so a host freeze that batches
	// line delivery cannot fabricate a burst out of sparse failures.
	// nil = no sink (tests, non-sing-box runners).
	OnUnderlayFlowFailure func(client string, uptimeSec int64, at time.Time)
	// OnRuleSetReloadFailure reports the tag of a local rule-set whose changed
	// file sing-box could not open: it keeps the previous rules and does not
	// retry, so the supervisor has to produce a new change. nil = no sink.
	OnRuleSetReloadFailure func(tag string)
	// EgressOwner attributes a failed destination to the underlay client its
	// explicit route (dnsName: its DNS rule's server) goes through, for the
	// egress-failure tally. nil = no attribution.
	EgressOwner func(host string, dnsName bool) EgressOwner
	// OnEgressFailure receives every failure the egress-failure tally records,
	// attribution applied. It feeds the supervisor's "outbound connections
	// failing" alarm, which owns raise/clear (the pipeline only runs when a
	// line arrives, so it cannot notice the failures stopping). nil = no sink.
	OnEgressFailure func(EgressFailure)
}

// EgressFailure is one outbound failure as the egress-failure tally recorded
// it: the destination, its cause class, the underlay client responsible when
// known, and whether the host came from a DNS line (a name) or a dial line
// (host:port).
type EgressFailure struct {
	Host    string
	Cause   string
	Via     string
	DNSName bool
	At      time.Time
}

// EgressOwner is the underlay client behind one failed destination, as the
// supervisor sees it at the moment the failure line arrives.
type EgressOwner struct {
	Client string // "" = no explicit rule sends the host through a client
	Scoped bool   // Client is not the default egress (route.final)
	Ready  bool   // Client is Up and its routes are not held fail-closed
}

// Runner spawns a single process, streams its stdout/stderr into the bus, and
// blocks until the process exits OR ctx is cancelled. It emits Starting,
// Running and Exited events but NEVER Restarting/Frozen — those belong to the
// activator that owns the policy.
type Runner struct {
	spec     RunnerSpec
	bus      *events.Bus
	log      zerolog.Logger
	stopping atomic.Bool

	errorMu   sync.Mutex
	errorTail []string
}

func NewRunner(spec RunnerSpec, bus *events.Bus, log zerolog.Logger) *Runner {
	return &Runner{spec: spec, bus: bus, log: log}
}

// RecentErrorLines returns up to errorTailCap most recent ERROR/FATAL/WARN
// lines drained from the child's pipes (typically stderr). Used by the
// activator to build a fast-fail diagnostic when the child dies almost
// immediately after start.
func (r *Runner) RecentErrorLines() []string {
	r.errorMu.Lock()
	defer r.errorMu.Unlock()
	if len(r.errorTail) == 0 {
		return nil
	}
	out := make([]string, len(r.errorTail))
	copy(out, r.errorTail)
	return out
}

func (r *Runner) recordErrorLine(msg string) {
	r.errorMu.Lock()
	defer r.errorMu.Unlock()
	if len(r.errorTail) >= errorTailCap {
		copy(r.errorTail, r.errorTail[1:])
		r.errorTail = r.errorTail[:errorTailCap-1]
	}
	r.errorTail = append(r.errorTail, msg)
}

// Run executes the process once. Returns:
//   - nil when ctx is cancelled (after graceful stop).
//   - the child's exit error when the child exits on its own.
//   - a start-failure error if process or pipe setup fails.
func (r *Runner) Run(ctx context.Context) error {
	r.emit(events.Starting, 0, nil)
	r.info("starting %s", r.spec.Name)

	if r.spec.PreStart != nil {
		r.spec.PreStart(ctx)
	}

	cmd := exec.Command(r.spec.Path, r.spec.Args...)
	if cmd.Err != nil {
		return fmt.Errorf("start: %w", cmd.Err)
	}
	if cmd.Path == "" {
		return fmt.Errorf("start: empty executable path")
	}
	for _, entry := range r.spec.Env {
		if strings.ContainsRune(entry, 0) {
			return fmt.Errorf("start: environment variable contains NUL")
		}
	}
	cmd.Env = r.spec.Env
	cmd.Dir = r.spec.Dir

	stdin, err := os.Open(os.DevNull)
	if err != nil {
		return fmt.Errorf("stdin: %w", err)
	}
	stdout, outWrite, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		return fmt.Errorf("stdout pipe: %w", err)
	}
	defer stdout.Close()
	stderr, errWrite, err := os.Pipe()
	if err != nil {
		_ = stdin.Close()
		_ = outWrite.Close()
		return fmt.Errorf("stderr pipe: %w", err)
	}
	defer stderr.Close()

	proc, tree, err := startProcess(cmd, []*os.File{stdin, outWrite, errWrite})
	_ = stdin.Close()
	_ = outWrite.Close()
	_ = errWrite.Close()
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	defer tree.close()

	pid := proc.Pid
	r.emit(events.Running, pid, nil)
	r.info("%s running (pid %d)", r.spec.Name, pid)

	var pipesWG sync.WaitGroup
	pipesWG.Add(2)
	go func() { defer pipesWG.Done(); r.pipeLogs(stdout, events.LvlInfo) }()
	go func() { defer pipesWG.Done(); r.pipeLogs(stderr, events.LvlWarn) }()

	waitCh := make(chan error, 1)
	go func() {
		state, err := proc.Wait()
		if err == nil && !state.Success() {
			err = &exec.ExitError{ProcessState: state}
		}
		waitCh <- err
	}()

	select {
	case err := <-waitCh:
		tree.close()
		r.drainPipes(&pipesWG)
		r.emit(events.Exited, 0, err)
		return err
	case <-ctx.Done():
		r.stopping.Store(true)
		r.gracefulStop(proc, tree, waitCh)
		tree.close()
		r.drainPipes(&pipesWG)
		r.emit(events.Exited, 0, nil)
		return nil
	}
}

// drainPipes waits for the stdout/stderr scanner goroutines to finish, bounded
// by pipeLogsDrainTimeout. The bound matters on shutdown where we don't want
// to block the supervisor's stop sequence.
func (r *Runner) drainPipes(wg *sync.WaitGroup) {
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(pipeLogsDrainTimeout):
	}
}

// gracefulStop tries the configured StopSignal first, then kills the whole
// process tree if the child doesn't exit in time. For StopKill, skips the
// graceful step.
func (r *Runner) gracefulStop(proc *os.Process, tree *processTree, waitCh <-chan error) {
	pid := proc.Pid
	timeout := r.spec.ShutdownTimeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	if r.spec.StopSignal == StopKill {
		r.killAndWait(proc, tree, waitCh)
		return
	}

	if err := sendCtrlBreak(pid); err != nil {
		r.warn("ctrl-break failed for pid %d: %v — falling back to process-tree kill", pid, err)
		r.killAndWait(proc, tree, waitCh)
		return
	}
	r.info("sent CTRL_BREAK to pid %d, waiting up to %s", pid, timeout)

	select {
	case <-waitCh:
		r.info("%s exited gracefully", r.spec.Name)
	case <-time.After(timeout):
		r.warn("graceful shutdown timed out — killing process tree for pid %d", pid)
		r.killAndWait(proc, tree, waitCh)
	}
}

func (r *Runner) killAndWait(proc *os.Process, tree *processTree, waitCh <-chan error) {
	if err := tree.kill(proc); err != nil {
		r.warn("process-tree kill failed for pid %d: %v", proc.Pid, err)
	}
	select {
	case <-waitCh:
	case <-time.After(forceKillWaitTimeout):
		r.warn("process-tree kill wait timed out after %s for pid %d; continuing shutdown", forceKillWaitTimeout, proc.Pid)
	}
}

func (r *Runner) pipeLogs(rd io.Reader, lvl events.Level) {
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	filters := newLogFilterPipeline(r.spec, r.bus, r.log, r.stopping.Load, r.emitRuntimeAlert)
	defer func() { filters.Flush(time.Now()) }() // the time the pipe closed, not opened
	for sc.Scan() {
		msg := sc.Text()
		if effective := pipedLogLevel(r.spec.Source, lvl, msg); effective >= events.LvlError {
			r.recordErrorLine(stripANSI(msg))
		}
		filters.Handle(msg, lvl, time.Now())
	}
}

// stripANSI removes ANSI SGR escapes so error-tail lines stay grep- and
// UI-friendly. sing-box wraps `ERROR`/`FATAL` prefixes in colour codes which
// would otherwise leak into a startup-alert banner.
func stripANSI(msg string) string {
	clean := ansiSGRRe.ReplaceAllString(msg, "")
	return strings.TrimSpace(clean)
}

func pipedLogLevel(src events.Source, fallback events.Level, msg string) events.Level {
	if src != events.SrcSingBox {
		return fallback
	}
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))
	switch {
	case strings.HasPrefix(clean, "TRACE"), strings.HasPrefix(clean, "DEBUG"):
		return events.LvlDebug
	case strings.HasPrefix(clean, "INFO"):
		return events.LvlInfo
	case strings.HasPrefix(clean, "WARN"):
		return events.LvlWarn
	case strings.HasPrefix(clean, "ERROR"), strings.HasPrefix(clean, "FATAL"), strings.HasPrefix(clean, "PANIC"):
		return events.LvlError
	default:
		return fallback
	}
}

func (r *Runner) emit(k events.Kind, pid int, err error) {
	r.bus.Publish(events.Event{Kind: k, PID: pid, At: time.Now(), Err: err, Client: r.spec.Client})
}

func (r *Runner) emitRuntimeAlert(at time.Time, finding events.ConfigFinding) {
	r.bus.Publish(events.Event{Kind: events.RuntimeAlert, At: at, RuntimeAlert: finding})
	// Persist it too: the bus copy only reaches the in-memory attention queue,
	// so without this a burst alert (B73 socks5 rejects) leaves no trace in
	// watchdog.log and none at all in --headless. Filters own the rate limiting.
	logger.ForwardRuntimeAlert(r.log, r.bus, finding)
}

func (r *Runner) info(format string, args ...any) {
	logger.Forward(r.log, r.bus, events.LvlInfo, events.SrcSupervisor, r.spec.Client, fmt.Sprintf(format, args...))
}

func (r *Runner) warn(format string, args ...any) {
	logger.Forward(r.log, r.bus, events.LvlWarn, events.SrcSupervisor, r.spec.Client, fmt.Sprintf(format, args...))
}
