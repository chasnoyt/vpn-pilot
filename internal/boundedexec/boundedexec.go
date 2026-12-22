// Package boundedexec waits for child processes with a hard ceiling.
//
// exec.Cmd.Wait returns only once the process has exited. A context deadline
// makes exec kill the child, and Cmd.WaitDelay bounds how long Wait then waits
// for the I/O pipes — but neither bounds the wait for the process itself. A
// child that a kill cannot finish (a thread stuck in the kernel, in practice a
// wedged driver) keeps Wait, and the goroutine calling it, blocked forever.
//
// Measured 2026-11-12: the run_by=cli connect of a Cisco client (pwsh) was
// killed at its 30 s timeout and stayed alive with one thread for 27 hours;
// the activator sat in Cmd.Wait the whole time — no failure, no retry, no log
// line, [n] ignored — and the corporate tunnel stayed down overnight.
//
// Wait/Run/Output/CombinedOutput give the process ctx's lifetime plus
// WaitDelay plus AbandonGrace to exit after ctx ends. Past that the child is
// killed once more and abandoned: the call returns an *AbandonedError, the
// abandon hook reports it, and a background goroutine keeps waiting so the
// hook can report the late exit too. A ctx without a deadline or cancel keeps
// the old, unbounded behaviour — every runtime caller passes a timeout.
package boundedexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"
)

// DefaultWaitDelay is set on a command that has none before Run starts it, so
// a child's own children holding the output pipes cannot stretch the wait.
const DefaultWaitDelay = 2 * time.Second

// abandonGrace is how long a killed process may take to exit beyond its
// WaitDelay before it is abandoned. A healthy kill completes in milliseconds.
var abandonGrace = 5 * time.Second

// waitFn is the wait primitive; tests replace it to simulate a process that
// never exits.
var waitFn = func(cmd *exec.Cmd) error { return cmd.Wait() }

// AbandonedError reports a process that did not exit after it was killed.
type AbandonedError struct {
	Path   string        // executable as started
	PID    int           // process id
	Cause  error         // why it was killed: the ctx error
	Waited time.Duration // time from ctx end to abandoning it
}

func (e *AbandonedError) Error() string {
	return fmt.Sprintf("%s (pid %d) did not exit %s after it was killed — abandoned; "+
		"a process a kill cannot end is held by the host kernel or a driver (check the nonpaged pool; a reboot clears it)",
		filepath.Base(e.Path), e.PID, e.Waited.Round(100*time.Millisecond))
}

func (e *AbandonedError) Unwrap() error { return e.Cause }

// Event is what the abandon hook receives: once when a process is abandoned
// (Exited false) and once more if it ever exits (Exited true, After = time
// since it was abandoned).
type Event struct {
	Path   string
	PID    int
	Exited bool
	After  time.Duration
	Err    *AbandonedError // set on the abandon event
}

var (
	hook      atomic.Pointer[func(Event)]
	abandoned atomic.Int64
)

// SetAbandonHook installs the process-wide reporter (the watchdog logs and
// alerts from it). nil removes it. The hook must not block.
func SetAbandonHook(fn func(Event)) {
	if fn == nil {
		hook.Store(nil)
		return
	}
	hook.Store(&fn)
}

// Abandoned returns how many abandoned processes have not exited yet.
func Abandoned() int { return int(abandoned.Load()) }

func report(e Event) {
	if fn := hook.Load(); fn != nil {
		(*fn)(e)
	}
}

// Run starts cmd and waits for it like Wait. A command without WaitDelay gets
// DefaultWaitDelay.
func Run(ctx context.Context, cmd *exec.Cmd) error {
	if cmd.WaitDelay == 0 {
		cmd.WaitDelay = DefaultWaitDelay
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return Wait(ctx, cmd)
}

// Wait waits for a started cmd. ctx must be the context that bounds the
// command (the one given to exec.CommandContext); a command built without one
// is killed here when ctx ends. Returns Cmd.Wait's error, or an
// *AbandonedError when the process outlived ctx by WaitDelay+abandonGrace.
func Wait(ctx context.Context, cmd *exec.Cmd) error {
	done := make(chan error, 1)
	go func() { done <- waitFn(cmd) }()

	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	ended := time.Now()
	if cmd.Cancel == nil && cmd.Process != nil {
		// Not built with exec.CommandContext: nobody else kills it.
		_ = cmd.Process.Kill()
	}
	timer := time.NewTimer(cmd.WaitDelay + abandonGrace)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-timer.C:
	}

	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
		_ = cmd.Process.Kill() // one more try; the first one did not finish it
	}
	ab := &AbandonedError{Path: cmd.Path, PID: pid, Cause: ctx.Err(), Waited: time.Since(ended)}
	abandoned.Add(1)
	at := time.Now()
	report(Event{Path: cmd.Path, PID: pid, Err: ab})
	go func() {
		<-done
		abandoned.Add(-1)
		report(Event{Path: cmd.Path, PID: pid, Exited: true, After: time.Since(at)})
	}()
	return ab
}

// CombinedOutput is exec.Cmd.CombinedOutput under Run's ceiling. On an
// abandoned process it returns the output collected so far.
func CombinedOutput(ctx context.Context, cmd *exec.Cmd) ([]byte, error) {
	if cmd.Stdout != nil || cmd.Stderr != nil {
		return nil, errors.New("boundedexec: Stdout or Stderr already set")
	}
	var b lockedBuffer
	cmd.Stdout, cmd.Stderr = &b, &b
	err := Run(ctx, cmd)
	return b.Bytes(), err
}

// Output is exec.Cmd.Output under Run's ceiling: stdout is returned, stderr
// lands in *exec.ExitError.Stderr when the command fails.
func Output(ctx context.Context, cmd *exec.Cmd) ([]byte, error) {
	if cmd.Stdout != nil {
		return nil, errors.New("boundedexec: Stdout already set")
	}
	var stdout, stderr lockedBuffer
	cmd.Stdout = &stdout
	captureErr := cmd.Stderr == nil
	if captureErr {
		cmd.Stderr = &stderr
	}
	err := Run(ctx, cmd)
	var ee *exec.ExitError
	if captureErr && errors.As(err, &ee) {
		ee.Stderr = stderr.Bytes()
	}
	return stdout.Bytes(), err
}

// StubForTest replaces the wait primitive (nil keeps it) and the abandon
// grace for tests in other packages; restore undoes both. Not for production
// use, and not safe while commands are waiting.
func StubForTest(wait func(*exec.Cmd) error, grace time.Duration) (restore func()) {
	prevWait, prevGrace := waitFn, abandonGrace
	if wait != nil {
		waitFn = wait
	}
	abandonGrace = grace
	return func() { waitFn, abandonGrace = prevWait, prevGrace }
}

// NeverExits is a wait primitive for StubForTest: it lets the real process be
// killed and reaped but reports nothing until release is closed — the shape
// of a process a kill cannot end.
func NeverExits(release <-chan struct{}) func(*exec.Cmd) error {
	return func(cmd *exec.Cmd) error {
		err := cmd.Wait()
		<-release
		return err
	}
}

// lockedBuffer lets an abandoned process's copy goroutines keep writing while
// the caller reads what arrived.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) Bytes() []byte {
	l.mu.Lock()
	defer l.mu.Unlock()
	return bytes.Clone(l.b.Bytes())
}
