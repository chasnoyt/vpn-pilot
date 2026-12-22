// Package singleton enforces single-instance semantics for the watchdog
// at startup. A new watchdog process always kills any older watchdog.exe
// it finds (other than itself) and any leftover sing-box.exe before
// continuing — two parallel watchdogs would race for:
//
//   - sing-box's clash_api listen socket (127.0.0.1:9090);
//   - sing-box-master-tun adapter ownership;
//   - HKCU ProxyOverride writes (proxyguard);
//   - Wintun Conflict Guard's Disable/Enable transitions on the same
//     adapter set;
//   - the watchdog.log file rotation.
//
// History: when start.ps1 was triggered while a previous watchdog was
// still alive (UAC double-click, stop-watchdog.ps1 racing with start,
// stale instance from a previous session), the new sing-box would fail
// with "listen tcp 127.0.0.1:9090: bind: Only one usage of each socket
// address" and the user would end up with two TUI windows and broken
// routing. This package eliminates that whole class of failures.
//
// Windows-only. Methods are safe for concurrent calls but realistically
// only ever called once, at the very top of runNormal.
package singleton

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"
)

// LogFn matches the wintunguard / dnscleanup / proxyguard logging seam.
// nil log is allowed and silences output.
type LogFn func(level, msg string)

const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

const logPrefix = "singleton"

// gracefulWait is how long we give an older watchdog to teardown after a
// soft taskkill before escalating to /F. Bubble Tea's xterm-mode cleanup
// (focus-reporting / mouse / alt-screen disable) takes ~50 ms, but a
// hung TUI might need a bit more.
const gracefulWait = 3 * time.Second

// orphanSingBoxWait is the grace period after force-killing leftover
// sing-box.exe before we let the supervisor start a new one. Gives the
// OS time to release TCP/UDP listen sockets (clash_api on 9090 plus the
// tun-DNS UDP socket).
const orphanSingBoxWait = time.Second

// Process-name constants (kept lowercase, compared case-insensitively
// against PROCESSENTRY32W szExeFile). Without ".exe" — that's added by
// the formatter where needed.
const (
	procWatchdog = "watchdog"
	procSingBox  = "sing-box"
)

// Seams for testability. Production wires native Windows ToolHelp32 +
// taskkill.exe; tests substitute closures.
type runner struct {
	enumerateF func(ctx context.Context, namePrefix string) ([]int, error)
	taskkillF  func(ctx context.Context, pid int, force bool) error
	sleepF     func(ctx context.Context, d time.Duration)
}

var defaultRunner = runner{
	enumerateF: nativeEnumerate,
	taskkillF:  nativeTaskkill,
	sleepF:     defaultSleep,
}

func defaultSleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// KillOlderInstances finds any other watchdog.exe and sing-box.exe
// processes and terminates them before returning. Errors are non-fatal:
// a warn-level log entry is emitted and the watchdog continues startup
// — the worst case downstream is a port-conflict error from sing-box
// which the user can surface manually.
//
// Order is deliberate:
//
//  1. Graceful taskkill of older watchdog PIDs (soft signal — lets the
//     old TUI run its Bubble Tea teardown so terminal modes don't leak).
//  2. Wait gracefulWait (3 s) for them to exit.
//  3. Force-kill survivors with taskkill /F.
//  4. Force-kill every remaining sing-box.exe — those are orphans by
//     definition (we just removed all watchdogs that could own them).
//  5. Wait orphanSingBoxWait (1 s) for sockets to release.
func KillOlderInstances(ctx context.Context, log LogFn) {
	if log == nil {
		log = func(string, string) {}
	}
	defaultRunner.kill(ctx, log)
}

func (r runner) kill(ctx context.Context, log LogFn) {
	self := os.Getpid()

	older, err := r.findOtherPIDs(ctx, procWatchdog, self)
	if err != nil {
		log(LevelWarn, fmt.Sprintf("%s: enumerate watchdog processes failed: %v — proceeding without cleanup", logPrefix, err))
	} else if len(older) > 0 {
		log(LevelInfo, fmt.Sprintf("%s: found %d older watchdog.exe instance(s): %v — sending graceful taskkill", logPrefix, len(older), older))
		for _, pid := range older {
			if err := r.taskkillF(ctx, pid, false); err != nil {
				log(LevelInfo, fmt.Sprintf("%s: graceful taskkill PID=%d: %v (will retry forced)", logPrefix, pid, err))
			}
		}
		r.sleepF(ctx, gracefulWait)

		survivors, _ := r.findOtherPIDs(ctx, procWatchdog, self)
		survivors = intersect(survivors, older)
		if len(survivors) > 0 {
			log(LevelWarn, fmt.Sprintf("%s: %d instance(s) still alive after %s — force-killing: %v", logPrefix, len(survivors), gracefulWait, survivors))
			for _, pid := range survivors {
				if err := r.taskkillF(ctx, pid, true); err != nil {
					log(LevelWarn, fmt.Sprintf("%s: force taskkill PID=%d: %v", logPrefix, pid, err))
				}
			}
		}
	}

	// Orphan sing-box: every sing-box.exe alive at this point is an
	// orphan (no parent watchdog can own it any longer). Always force
	// — sing-box's graceful shutdown can take 10+ seconds while wintun
	// unwinds, blocking our startup.
	sb, err := r.findOtherPIDs(ctx, procSingBox, self)
	if err != nil {
		log(LevelWarn, fmt.Sprintf("%s: enumerate sing-box processes failed: %v", logPrefix, err))
	} else if len(sb) > 0 {
		log(LevelInfo, fmt.Sprintf("%s: nuking %d orphan sing-box.exe instance(s): %v", logPrefix, len(sb), sb))
		for _, pid := range sb {
			if err := r.taskkillF(ctx, pid, true); err != nil {
				log(LevelWarn, fmt.Sprintf("%s: force taskkill sing-box PID=%d: %v", logPrefix, pid, err))
			}
		}
		r.sleepF(ctx, orphanSingBoxWait)
	}
}

// OtherInstancePIDs returns the PIDs of processes named `name` (with or
// without ".exe"), excluding the calling process, sorted ascending.
// Used by the `watchdog stop` subcommand to locate the running TUI
// instance(s) to signal. Windows-only; returns an error elsewhere.
func OtherInstancePIDs(ctx context.Context, name string) ([]int, error) {
	return defaultRunner.findOtherPIDs(ctx, name, os.Getpid())
}

// findOtherPIDs returns the PIDs of processes whose image name matches
// namePrefix (with or without ".exe"), excluding `self`. Returned slice
// is sorted ascending for log determinism.
func (r runner) findOtherPIDs(ctx context.Context, namePrefix string, self int) ([]int, error) {
	pids, err := r.enumerateF(ctx, namePrefix)
	if err != nil {
		return nil, err
	}
	out := pids[:0]
	for _, p := range pids {
		if p != self {
			out = append(out, p)
		}
	}
	sort.Ints(out)
	return out, nil
}

// intersect returns the elements of `a` that are also in `b`. Order
// follows `a`. Used to detect taskkill survivors.
func intersect(a, b []int) []int {
	if len(a) == 0 || len(b) == 0 {
		return nil
	}
	set := make(map[int]struct{}, len(b))
	for _, x := range b {
		set[x] = struct{}{}
	}
	out := make([]int, 0, len(a))
	for _, x := range a {
		if _, ok := set[x]; ok {
			out = append(out, x)
		}
	}
	return out
}

// normalizeName strips a trailing ".exe" (case-insensitive) so callers
// can pass either "watchdog" or "watchdog.exe". Lowercases the result.
// Exported only for tests in this package.
func normalizeName(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	return strings.TrimSuffix(n, ".exe")
}
