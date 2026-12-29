package ciscologin

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Exit codes: the run_by=cli contract of the supervisor's failure policy
// (internal/activator/failure_policy.go, B177).
const (
	ExitOK           = 0
	ExitFailed       = 1
	ExitUsage        = 2
	ExitThrottled    = 75 // declined to try now (+ "retry-after=<s>")
	ExitAuthRejected = 77 // the login is rejected: no automatic attempt until a manual restart
	ExitToolConfig   = 78 // the tool cannot run as configured
)

// transport is one running `vpncli -s connect`.
type transport struct {
	stdout io.Reader
	stdin  io.WriteCloser
	kill   func()
	wait   func()
}

type dialFunc func(ctx context.Context) (*transport, error)

// Package vars so tests can replace the clock source, the waiting and the
// console code page of the fake tool.
var (
	sleepFn      = time.Sleep
	serverUnixFn = serverUnix
	decodeOutput = decodeANSI
)

// serverUnix reads the gateway's clock from the HTTP Date header. The request
// goes out like any other connection of this host (no proxy from the
// environment), so the supervisor's routing decides its path.
func serverUnix(url string) (int64, bool) {
	c := &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			Proxy:               nil,
			TLSHandshakeTimeout: 3 * time.Second,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := c.Get(url)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close() //nolint:errcheck
	t, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return 0, false
	}
	return t.Unix(), true
}

// clockSkew is what to add to the local clock for TOTP: a local clock half a
// minute off is one whole TOTP step (measured on the first installation).
func clockSkew(set Settings, cached int64) (int64, string) {
	if strings.EqualFold(set.ClockURL, "local") {
		return 0, "local"
	}
	u := set.ClockURL
	if u == "" {
		u = "https://" + set.Host + "/"
	}
	if srv, ok := serverUnixFn(u); ok {
		return srv - time.Now().Unix(), "server"
	}
	if cached != 0 {
		return cached, "cached"
	}
	return 0, "local (gateway clock unavailable)"
}

func dialVpncli(set Settings) dialFunc {
	return func(context.Context) (*transport, error) {
		cmd := exec.Command(set.vpncliPath(), "-s", "connect", set.Host)
		cmd.SysProcAttr = hiddenProc()
		stdin, err := cmd.StdinPipe()
		if err != nil {
			return nil, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			return nil, fmt.Errorf("start %s: %w", set.vpncliPath(), err)
		}
		return &transport{
			stdout: stdout,
			stdin:  stdin,
			kill:   func() { _ = cmd.Process.Kill() },
			// Wait only after the reads ended (exec closes the pipe in Wait),
			// and never forever: a killed helper that does not die must not
			// hold the attempt (B260).
			wait: func() {
				done := make(chan struct{})
				go func() { _ = cmd.Wait(); close(done) }()
				select {
				case <-done:
				case <-time.After(15 * time.Second):
					_ = cmd.Process.Kill()
					select {
					case <-done:
					case <-time.After(5 * time.Second):
					}
				}
			},
		}, nil
	}
}

// vpnConnected asks `vpncli state`. Connecting over a live session drops it,
// so every path checks first.
func vpnConnected(set Settings) bool {
	p, err := compilePatterns(set.Prompts)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, set.vpncliPath(), "state")
	cmd.SysProcAttr = hiddenProc()
	out, _ := cmd.Output()
	for _, line := range strings.Split(decodeANSI(out), "\n") {
		if p.Connected.MatchString(strings.ToLower(strings.TrimRight(line, " \t\r"))) {
			return true
		}
	}
	return false
}

// attempt is one login: pick the password, run the conversation, keep the
// store and the account guard consistent with what the gateway said. It
// reports whether the password was changed.
//
// Two passwords can exist: the current one and a pending candidate (generated
// for a change whose verdict was not seen). The current one is tried first; a
// rejection with a candidate on disk makes the next attempt try the candidate.
// Whichever the gateway accepts becomes the current one.
//
// startAt is the guard start this attempt was charged with (0 = none). When
// the gateway accepted the login and only the tunnel failed, that start is
// taken back: see tunnelOnlyFailure.
func attempt(ctx context.Context, st *Store, set Settings, dial dialFunc, echo io.Writer, tm Timing, startAt int64) (Result, bool) {
	unlock, err := st.Lock()
	if err != nil {
		return Result{Outcome: OutFailed, Reason: err.Error()}, false
	}
	defer unlock()

	var lines []string
	logf := func(s string) {
		lines = append(lines, s)
		if echo != nil {
			fmt.Fprintln(echo, s)
		}
	}
	defer func() { st.WriteLog(lines) }()
	fail := func(reason string) (Result, bool) {
		logf("RESULT outcome=" + string(OutFailed) + " reason=" + reason)
		return Result{Outcome: OutFailed, Reason: reason}, false
	}

	state := st.LoadState()
	usePending := st.has(filePending) && state.TryPendingNext
	file, which := filePassword, "current"
	if usePending {
		file, which = filePending, "pending"
	}
	loginPw, err := st.readSecret(file)
	if err != nil {
		return fail(fmt.Sprintf("%s: %v", file, err))
	}
	patterns, err := compilePatterns(set.Prompts)
	if err != nil {
		return fail(err.Error())
	}
	key, meta, hasTOTP, err := st.TOTP()
	if err != nil {
		return fail(err.Error())
	}
	skew, clock := clockSkew(set, state.SkewSec)
	logf(fmt.Sprintf("[%s] cisco-login: host %s, user %s, %s password, clock %s (skew %+ds)",
		time.Now().Format("2006-01-02 15:04:05"), set.Host, set.Username, which, clock, skew))

	rotated := false
	var promotionErr error
	in := Input{
		Username: set.Username, Group: set.Group, Password: loginPw,
		Patterns: patterns, Decode: decodeOutput, Log: logf, Timing: tm,
		OnLoginAccepted: func() {
			switch {
			case usePending:
				if err := st.PromotePending(time.Now()); err != nil {
					promotionErr = err
					logf("  ERROR: cannot store the confirmed password as current: " + err.Error())
					return
				}
				logf("  the gateway accepted the pending password: it is the current one now")
			case st.has(filePending):
				_ = os.Remove(st.path(filePending))
				logf("  the gateway accepted the current password: stale pending one discarded")
			}
		},
		OnChangeAccepted: func() {
			if err := st.PromotePending(time.Now()); err != nil {
				promotionErr = err
				logf("  ERROR: cannot store the new password as current (it stays pending): " + err.Error())
				return
			}
			rotated = true
			logf("  new password stored as current; the previous one is kept as a backup file")
		},
	}
	if set.generates() {
		in.NewPassword = func() (string, error) {
			// The pending file still holds the only confirmed password.
			if promotionErr != nil {
				return "", promotionErr
			}
			p, err := GeneratePassword(set.passwordLength(), set.Username)
			if err != nil {
				return "", err
			}
			// Durable first: once the gateway takes it, this file is the only copy.
			if err := st.writeSecret(filePending, p); err != nil {
				return "", fmt.Errorf("cannot save the new password before sending it: %w", err)
			}
			logf("  the gateway requires a new password: generated one and saved it as pending")
			return p, nil
		}
	}
	if hasTOTP {
		lastStep := int64(-1)
		in.TOTP = func() (string, error) {
			period := int64(meta.Period)
			t := time.Now().Unix() + skew
			if rem := period - t%period; rem < 5 || t/period == lastStep {
				logf(fmt.Sprintf("  waiting %ds for a fresh TOTP code", rem))
				sleepFn(time.Duration(rem)*time.Second + 500*time.Millisecond)
				t = time.Now().Unix() + skew
			}
			lastStep = t / period
			return TOTPCode(key, t, meta.Digits, meta.Period, meta.Algorithm), nil
		}
	}

	tr, err := dial(ctx)
	if err != nil {
		return fail(err.Error())
	}
	res := Run(ctx, in, tr.stdout, tr.stdin, tr.kill)
	tr.wait()

	// Account guard and candidate bookkeeping. Reload: quick phases of other
	// invocations may have recorded starts meanwhile.
	now := time.Now()
	state = st.LoadState()
	state.prune(now)
	if clock == "server" {
		state.SkewSec = skew
	}
	switch res.Outcome {
	case OutConnected:
		state.AuthFail = nil
	case OutAuthFailed:
		state.AuthFail = append(state.AuthFail, now.Unix())
		if usePending {
			state.TryPendingNext = false
		} else if st.has(filePending) {
			state.TryPendingNext = true
		}
	case OutChangeRejected:
		state.AuthFail = append(state.AuthFail, now.Unix())
		_ = os.Remove(st.path(filePending))
	case OutTOTPRejected, OutUnknownPrompt:
		state.AuthFail = append(state.AuthFail, now.Unix())
	case OutChangeRequired:
		// Retrying cannot help: hold at once.
		for len(state.AuthFail) < maxAuthFail {
			state.AuthFail = append(state.AuthFail, now.Unix())
		}
	}
	if res.LoginAccepted {
		state.TryPendingNext = promotionErr != nil
	}
	if startAt != 0 && tunnelOnlyFailure(res) && state.forgiveStart(startAt) {
		logf("  this start is not counted toward the start brake: the gateway accepted the login, only the tunnel failed")
	}
	if rotated {
		state.RotatedAt, state.RotationSeen = now.Unix(), false
	}
	state.LastOutcome, state.LastReason, state.LastAt = string(res.Outcome), res.Reason, now.Unix()
	if err := st.SaveState(state); err != nil {
		logf("  guard state not saved: " + err.Error())
	}
	logf(fmt.Sprintf("[%s] RESULT outcome=%s login-accepted=%t change-submitted=%t change-accepted=%t password-changed=%t%s",
		now.Format("15:04:05"), res.Outcome, res.LoginAccepted, res.ChangeSubmitted, res.ChangeAccepted, rotated, reasonSuffix(res.Reason)))
	return res, rotated
}

// tunnelOnlyFailure: the gateway accepted the login without an error and the
// attempt still ended without a session — the tunnel itself did not come up
// (2026-11-17: a flapping uplink reset the channel after "Выполняется
// подключение" three times in a row). Such a start cannot bring the account
// closer to a lockout, so the start brake must not count it; pacing these
// retries is the supervisor's job (B177). A password change whose verdict was
// not seen keeps its start: the account state is unknown there.
func tunnelOnlyFailure(r Result) bool {
	if !r.LoginAccepted || r.AuthError != "" || (r.ChangeSubmitted && !r.ChangeAccepted) {
		return false
	}
	return r.Outcome == OutTimeout || r.Outcome == OutFailed
}

func reasonSuffix(r string) string {
	if r == "" {
		return ""
	}
	return " reason=" + r
}
