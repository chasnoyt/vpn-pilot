package activator

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strconv"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/process"
)

// Failure policy (B177, owner 2026-10-05): ONE table decides what a failed
// attempt means for every client the supervisor drives — run_by=cli,
// run_by=master and sing-box itself. Activators only classify the outcome and
// wait out the verdict; nothing else paces retries. A client tool behind
// run_by=cli reports the class through its exit code. Its own brake stays as a
// guard for the account, but a brake refusal means "try again later", never a
// client failure: 2026-10-04 the OpenVPN tool's brake answered six of the ten
// attempts that froze the client.
//
//	class      reported as                         window  next attempt
//	transient  any other failure                   +1      fast backoff (1s…30s); max_restarts within
//	                                                       restart_window → frozen series (frozen_retry.go)
//	offline    uplink gate (run_by=cli only)       0       when the uplink returns (awaitUplink)
//	throttled  exit 75 [+ "retry-after=<sec>"]     0       once, after retry-after (default 5m)
//	auth       exit 77                             —       none until a manual restart
//	config     exit 78; master/sing-box fast-fail  —       none until a manual restart
//	restart    [n] / [o] in the TUI                —       at once; ends a frozen series
//
// The exit codes are the sysexits.h values, so a tool written for anything
// else is unlikely to return them by accident.
const (
	ExitThrottled    = 75 // EX_TEMPFAIL: the tool declined to try now
	ExitAuthRejected = 77 // EX_NOPERM: the login was rejected (after the tool's own retries)
	ExitToolConfig   = 78 // EX_CONFIG: the tool cannot run as configured
)

type failureClass int

const (
	failTransient failureClass = iota
	failThrottled
	failAuth
	failConfig
)

func (c failureClass) String() string {
	switch c {
	case failThrottled:
		return "throttled"
	case failAuth:
		return "auth"
	case failConfig:
		return "config"
	}
	return "transient"
}

// Package vars so tests can shrink them.
var (
	// defaultRetryAfter is the wait after a throttled refusal that named no time.
	defaultRetryAfter = 5 * time.Minute
	// minRetryAfter keeps a tool's "retry-after=0" from becoming a spin.
	minRetryAfter = 5 * time.Second
)

// retryAfterRe is the throttled-exit contract line: "retry-after=<seconds>"
// anywhere in the tool's output.
var retryAfterRe = regexp.MustCompile(`(?i)\bretry-after=(\d{1,7})\b`)

// parseRetryAfter returns the wait a retry-after line names; ok is false when
// the line carries none.
func parseRetryAfter(line string) (time.Duration, bool) {
	m := retryAfterRe.FindStringSubmatch(line)
	if m == nil {
		return 0, false
	}
	s, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return time.Duration(s) * time.Second, true
}

// classifyCLIExit maps a connect command's error onto the table. Only a process
// that exited with a contract code leaves "transient"; a timeout, a failed
// start or any other code stays transient.
func classifyCLIExit(err error) failureClass {
	var ee *exec.ExitError
	if !errors.As(err, &ee) {
		return failTransient
	}
	switch ee.ExitCode() {
	case ExitThrottled:
		return failThrottled
	case ExitAuthRejected:
		return failAuth
	case ExitToolConfig:
		return failConfig
	}
	return failTransient
}

type verdictKind int

const (
	verdictBackoff   verdictKind = iota // degraded; retry after a fast backoff
	verdictThrottled                    // degraded; retry once after retry-after, not counted
	verdictFrozen                       // frozen; one attempt per frozen-series step
	verdictHold                         // frozen; no automatic attempt at all
)

// verdict is the policy's answer to one failed attempt.
type verdict struct {
	kind     verdictKind
	class    failureClass
	wait     time.Duration
	auto     bool // false: only a manual restart (or shutdown) ends the wait
	entering bool // verdictFrozen: the first step of a series
	step     int  // verdictFrozen: the series step being waited for
}

// failurePolicy is one activator's instance of the table: its rolling window
// and its frozen series. Touched only by the activator's loop goroutine.
type failurePolicy struct {
	window *process.RollingWindow
	frozen frozenSeries
}

func newFailurePolicy(maxRestarts int, restartWindow, frozenRetryMax time.Duration) failurePolicy {
	return failurePolicy{
		window: process.NewRollingWindow(maxRestarts, restartWindow),
		frozen: newFrozenSeries(frozenRetryMax, restartWindow),
	}
}

// onFailure records a failed attempt of the given class and returns what the
// activator does next. Offline failures and manual restarts never get here.
func (p *failurePolicy) onFailure(class failureClass, retryAfter time.Duration, now time.Time) verdict {
	switch class {
	case failThrottled:
		// The tool refused to try: says nothing about the client, so neither
		// the window nor a running frozen series moves.
		return verdict{kind: verdictThrottled, class: class, wait: p.throttleWait(retryAfter), auto: true}
	case failAuth, failConfig:
		// Only a person can fix these; retrying would only add failed logins.
		p.frozen.end()
		return verdict{kind: verdictHold, class: class}
	}
	p.window.Record(now)
	if p.frozen.active || p.window.Tripped(now) {
		entering := !p.frozen.active
		wait, auto := p.frozen.next()
		return verdict{kind: verdictFrozen, class: class, wait: wait, auto: auto, entering: entering, step: p.frozen.n}
	}
	return verdict{kind: verdictBackoff, class: class, wait: process.NextDelay(p.window.Count(now)), auto: true}
}

// throttleWait bounds a tool's retry-after: at least minRetryAfter, at most the
// frozen-series cap (a refusal never waits longer than a frozen client would).
func (p *failurePolicy) throttleWait(d time.Duration) time.Duration {
	if d <= 0 {
		d = defaultRetryAfter
	}
	if d < minRetryAfter {
		d = minRetryAfter
	}
	limit := p.frozen.max
	if limit <= 0 {
		limit = config.DefaultFrozenRetryMax
	}
	if d > limit {
		d = limit
	}
	return d
}

// onUserRestart ends a frozen series: a manual restart tries at once and the
// next freeze starts counting from scratch.
func (p *failurePolicy) onUserRestart() {
	if p.frozen.active {
		p.window.Reset()
		p.frozen.end()
	}
}

// stableTimer fires once the client has stayed Up for restart_window while a
// frozen series runs; nil otherwise. stop must be called.
func (p *failurePolicy) stableTimer() (<-chan time.Time, func()) { return p.frozen.stableTimer() }

// onStable ends the series after a stable Up.
func (p *failurePolicy) onStable() {
	p.window.Reset()
	p.frozen.end()
}

type wake int

const (
	wakeDone    wake = iota // ctx ended
	wakeRestart             // manual restart
	wakeTimer               // the verdict's wait is over
	wakeUplink              // the uplink dropped during a backoff
)

// waitVerdict holds an activator for one verdict. A backoff also wakes when the
// uplink drops (wakeOnUplinkDrop), so a run_by=cli client parks in awaitUplink
// and reconnects the moment it returns rather than after the remaining backoff.
func waitVerdict(ctx context.Context, restartCh <-chan struct{}, v verdict, wakeOnUplinkDrop bool) wake {
	var fire <-chan time.Time
	if v.auto {
		t := time.NewTimer(v.wait)
		defer t.Stop()
		fire = t.C
	}
	var changed <-chan struct{}
	if wakeOnUplinkDrop && v.kind == verdictBackoff {
		changed = netGateChanged()
	}
	for {
		select {
		case <-ctx.Done():
			return wakeDone
		case <-restartCh:
			return wakeRestart
		case <-fire:
			return wakeTimer
		case <-changed:
			if netGateOffline() {
				return wakeUplink
			}
			changed = netGateChanged()
		}
	}
}

// needsUserFinding is the runtime alert of a hold verdict: what the tool
// reported (INFO) and the one action that ends the hold (CTA).
func needsUserFinding(client string, class failureClass) events.ConfigFinding {
	f := events.ConfigFinding{
		Level:  events.SevError,
		Field:  "runtime.client." + client + ".needs_user",
		Client: client,
	}
	if class == failAuth {
		f.Message = fmt.Sprintf("%s: the client tool reports the login was rejected (exit %d) — automatic attempts stopped", client, ExitAuthRejected)
		f.Suggestion = "check the saved password/TOTP, then restart it [n]"
	} else {
		f.Message = fmt.Sprintf("%s: the client tool reports it cannot run as configured (exit %d) — automatic attempts stopped", client, ExitToolConfig)
		f.Suggestion = "fix the client tool setup (see its log), then restart it [n]"
	}
	return f
}
