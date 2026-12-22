package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"time"
)

// stopDeps are the injectable seams for the `stop` subcommand so the
// orchestration (find → signal → poll for exit) is unit-testable without
// touching real processes or the Windows console API. Production wiring
// is defaultStopDeps(); tests substitute fakes.
type stopDeps struct {
	findPIDs  func(ctx context.Context) ([]int, error)
	sendBreak func(pid int) error
	alive     func(ctx context.Context, pid int) (bool, error)
	sleep     func(ctx context.Context, d time.Duration)
	out       io.Writer
}

func defaultStopDeps() stopDeps {
	return stopDeps{
		findPIDs:  defaultFindPIDs,
		sendBreak: nativeSendCtrlBreak,
		alive:     defaultAlive,
		sleep: func(ctx context.Context, d time.Duration) {
			select {
			case <-ctx.Done():
			case <-time.After(d):
			}
		},
		out: os.Stdout,
	}
}

type stopArgs struct {
	pidCSV  string
	timeout time.Duration
}

// stopCmd is the `watchdog stop` subcommand: ask the running watchdog
// TUI to shut down *gracefully* (exit code 0) instead of force-killing
// it. Why this matters: under Windows Terminal's default closeOnExit, a
// process that exits 0 lets WT auto-close its tab, while a non-zero exit
// (what taskkill /F produces) leaves a dead "[process exited]" husk tab.
// The user's own `[q]` quit exits 0 and the tab closes cleanly — this
// gives external callers (stop-watchdog.ps1, the agent's restart flow)
// the same clean path.
//
// Mechanism: a foreign-console `taskkill /PID` (no /F) cannot reach a
// windowless ConPTY child — it has no owned top-level window to WM_CLOSE,
// so the soft kill is a no-op and the caller falls back to /F. Instead we
// AttachConsole to the target's console and broadcast CTRL_BREAK there;
// Go's runtime maps CTRL_BREAK → os.Interrupt, the watchdog's signal
// handler cancels the supervisor context, Bubble Tea tears down, and the
// process exits 0. See cmd/watchdog/stop_windows.go.
func stopCmd(args []string) error {
	fset := flag.NewFlagSet("stop", flag.ContinueOnError)
	fset.SetOutput(os.Stdout)
	fset.Usage = func() {
		fmt.Fprintln(os.Stdout, "usage: watchdog stop [--pid <n,n,...>] [--timeout <dur>]")
		fset.PrintDefaults()
	}
	pidCSV := fset.String("pid", "", "comma-separated PIDs to stop (default: every other watchdog.exe)")
	timeout := fset.Duration("timeout", 5*time.Second, "max wait for each target to exit after CTRL_BREAK")
	if err := fset.Parse(args); err != nil {
		return err
	}
	return runStop(stopArgs{pidCSV: *pidCSV, timeout: *timeout}, defaultStopDeps())
}

func runStop(in stopArgs, d stopDeps) error {
	ctx := context.Background()

	// Swallow the CTRL_BREAK we are about to broadcast. After AttachConsole
	// to the target, GenerateConsoleCtrlEvent(..,0) signals every process
	// sharing that console — including THIS helper. Registering os.Interrupt
	// here suppresses the default terminate action so the helper survives to
	// poll for the target's exit. A buffered channel with no drainer is
	// enough: signal.Notify never blocks and drops on overflow, and the mere
	// registration disables the default action.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	targets, err := resolveTargets(ctx, in, d)
	if err != nil {
		return err
	}
	if len(targets) == 0 {
		fmt.Fprintln(d.out, "[stop] no other watchdog.exe to stop")
		return nil
	}

	var failed []int
	for _, pid := range targets {
		if err := d.sendBreak(pid); err != nil {
			fmt.Fprintf(d.out, "[stop] PID %d: graceful CTRL_BREAK failed: %v\n", pid, err)
			failed = append(failed, pid)
			continue
		}
		if waitGone(ctx, d, pid, in.timeout) {
			fmt.Fprintf(d.out, "[stop] PID %d exited gracefully\n", pid)
		} else {
			fmt.Fprintf(d.out, "[stop] PID %d still alive after %s\n", pid, in.timeout)
			failed = append(failed, pid)
		}
	}

	if len(failed) > 0 {
		sort.Ints(failed)
		// Non-zero exit tells stop-watchdog.ps1 the graceful path did not
		// fully take, so it escalates to taskkill /F for the survivors.
		return fmt.Errorf("graceful stop did not confirm exit for PID(s) %v", failed)
	}
	return nil
}

func resolveTargets(ctx context.Context, in stopArgs, d stopDeps) ([]int, error) {
	if strings.TrimSpace(in.pidCSV) != "" {
		return parsePIDList(in.pidCSV)
	}
	pids, err := d.findPIDs(ctx)
	if err != nil {
		return nil, fmt.Errorf("enumerate watchdog: %w", err)
	}
	return pids, nil
}

// waitGone polls d.alive until the target is gone or the timeout elapses.
// An alive-check error is treated as "still alive" (keep polling) so a
// transient enumeration failure doesn't report a false graceful success.
func waitGone(ctx context.Context, d stopDeps, pid int, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		alive, err := d.alive(ctx, pid)
		if err == nil && !alive {
			return true
		}
		if !time.Now().Before(deadline) {
			return false
		}
		d.sleep(ctx, 200*time.Millisecond)
	}
}

func parsePIDList(csv string) ([]int, error) {
	parts := strings.Split(csv, ",")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return nil, fmt.Errorf("invalid pid %q: %w", p, err)
		}
		if n <= 0 {
			return nil, fmt.Errorf("invalid pid %d", n)
		}
		out = append(out, n)
	}
	return out, nil
}
