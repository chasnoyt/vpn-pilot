package ciscologin

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
)

// Outcome is what one `vpncli -s connect` conversation ended with.
type Outcome string

const (
	OutConnected      Outcome = "connected"
	OutAuthFailed     Outcome = "auth-failed"     // the gateway did not accept the login
	OutChangeRequired Outcome = "change-required" // a new password is required and none may be generated
	OutChangeRejected Outcome = "change-rejected" // the gateway refused the new password
	OutChangeUnknown  Outcome = "change-unknown"  // the new password was sent, the verdict never came
	OutTOTPRejected   Outcome = "totp-rejected"
	OutUnknownPrompt  Outcome = "unknown-prompt" // a question the catalog has no rule for; nothing was sent
	OutUIConflict     Outcome = "ui-conflict"    // the client GUI holds the connect capability
	OutTimeout        Outcome = "timeout"
	OutFailed         Outcome = "failed"
)

// Timing bounds one conversation. Zero fields take the defaults.
type Timing struct {
	PromptQuiet  time.Duration // output silence after which an unterminated line is a prompt
	SettleUp     time.Duration // after "connected": close stdin so vpncli exits
	SettleError  time.Duration // back at the command prompt after an error
	SettleSilent time.Duration // back at the command prompt after the login, nothing else said
	Idle         time.Duration // no output at all for this long = stuck
	Total        time.Duration
}

func (t Timing) orDefault() Timing {
	d := Timing{PromptQuiet: 400 * time.Millisecond, SettleUp: time.Second, SettleError: 2 * time.Second,
		SettleSilent: 6 * time.Second, Idle: 45 * time.Second, Total: 150 * time.Second}
	if t.PromptQuiet > 0 {
		d.PromptQuiet = t.PromptQuiet
	}
	if t.SettleUp > 0 {
		d.SettleUp = t.SettleUp
	}
	if t.SettleError > 0 {
		d.SettleError = t.SettleError
	}
	if t.SettleSilent > 0 {
		d.SettleSilent = t.SettleSilent
	}
	if t.Idle > 0 {
		d.Idle = t.Idle
	}
	if t.Total > 0 {
		d.Total = t.Total
	}
	return d
}

// Input is everything one conversation may answer with. The driver answers a
// prompt only by its label and only at the step where that prompt belongs; an
// unknown or misplaced prompt ends the conversation with nothing sent. That is
// the whole point: on 2026-11-15 a positional answer feed pushed the TOTP code
// and the banner "y" into a password-change form 250 times in a row.
type Input struct {
	Username string
	Group    string // sent only if the gateway asks; empty keeps its default
	Password string

	// NewPassword is called once when the gateway shows the password-change
	// form. It must make the candidate durable BEFORE returning: after the
	// gateway accepts it, the stored copy is the only one. nil = never change.
	NewPassword func() (string, error)
	// TOTP returns a fresh second-factor code; nil = none configured.
	TOTP func() (string, error)
	// OnLoginAccepted fires once when the gateway is seen to accept Password.
	OnLoginAccepted func()
	// OnChangeAccepted fires once when the gateway is seen to accept the new password.
	OnChangeAccepted func()

	Patterns Patterns
	Decode   func([]byte) string // console code page -> string; nil = UTF-8
	Log      func(string)        // sanitized transcript sink
	Timing   Timing
}

// Result is the verdict of one conversation.
type Result struct {
	Outcome         Outcome
	Reason          string
	LoginAccepted   bool
	ChangeSubmitted bool
	ChangeAccepted  bool
	AuthError       string
}

type session struct {
	in      Input
	w       io.Writer
	kill    func()
	secrets []string

	userSent, pwdSent, newSent, verifySent, bannerSent bool
	totpCount                                          int
	loginAccepted, changeAccepted, connected, cliError bool
	authError, newPw                                   string

	outcome Outcome
	reason  string
	done    bool
}

var (
	cliErrorRe = regexp.MustCompile(`^\s*>>\s*error`)
	// labelEchoRe: a non-notice line that starts with a password-like label and
	// carries something after it — keep the label, drop the rest.
	labelEchoRe = regexp.MustCompile(`(?i)^(\s*[^:>]{0,60}(?:парол|password|passcode|ответ|answer)[^:]{0,40}:\s*(?:\[[^\]]*\])?)\s*\S.*$`)
)

// Run drives one vpncli conversation: stdout is the tool's output, stdin its
// input, kill ends the process. It returns when the tool closes its output or
// the driver stops it.
func Run(ctx context.Context, in Input, stdout io.Reader, stdin io.WriteCloser, kill func()) Result {
	s := &session{in: in, w: stdin, kill: kill}
	if s.in.Decode == nil {
		s.in.Decode = func(b []byte) string { return string(b) }
	}
	t := in.Timing.orDefault()
	s.addSecret(in.Password)

	chunks := make(chan []byte, 64)
	go func() {
		defer close(chunks)
		buf := make([]byte, 8192)
		for {
			n, err := stdout.Read(buf)
			if n > 0 {
				chunks <- append([]byte(nil), buf[:n]...)
			}
			if err != nil {
				return
			}
		}
	}()
	defer func() {
		go func() {
			for range chunks { //nolint:revive // drain so the reader goroutine can end
			}
		}()
	}()

	every := t.PromptQuiet / 4
	if every > 40*time.Millisecond {
		every = 40 * time.Millisecond
	}
	if every < 2*time.Millisecond {
		every = 2 * time.Millisecond
	}
	tick := time.NewTicker(every)
	defer tick.Stop()

	// quiet is the silence this loop has watched, not the time since the last
	// output: a tick that comes late (a slow callback, a frozen host) adds at most
	// half of PromptQuiet, so one stall can never pass for a quiet tool.
	var pending []byte
	var quiet time.Duration
	start, mark := time.Now(), time.Now()
	closing, eof := false, false
	for !s.done && !eof {
		select {
		case <-ctx.Done():
			s.stop(OutTimeout, "cancelled: "+ctx.Err().Error())
		case c, ok := <-chunks:
			if !ok {
				eof = true
				break
			}
			pending = append(pending, c...)
			quiet, mark = 0, time.Now()
			for !s.done {
				i := bytes.IndexByte(pending, '\n')
				if i < 0 {
					break
				}
				line := s.in.Decode(pending[:i])
				pending = pending[i+1:]
				s.onLine(line)
			}
		case <-tick.C:
			now := time.Now()
			quiet += min(now.Sub(mark), t.PromptQuiet/2)
			mark = now
			if len(chunks) > 0 { // select may pick the tick although output is waiting
				quiet = 0
			}
			tail := stripCmdPrompt(s.in.Decode(pending))
			if !closing && quiet >= t.PromptQuiet && strings.TrimSpace(tail) != "" {
				if s.onPrompt(tail) {
					pending = pending[:0]
					quiet, mark = 0, time.Now()
					continue
				}
			}
			if !closing {
				atCmd := strings.TrimSpace(tail) == "" && len(bytes.TrimSpace(pending)) > 0
				if (s.connected && quiet >= t.SettleUp) ||
					(atCmd && (s.authError != "" || s.cliError) && quiet >= t.SettleError) ||
					(atCmd && s.pwdSent && quiet >= t.SettleSilent) {
					closing = true
					_ = stdin.Close() // EOF: vpncli leaves on its own
				}
			}
			switch {
			case quiet >= t.Idle:
				s.stop(OutTimeout, fmt.Sprintf("no output for %s; unterminated tail %q", t.Idle, strings.TrimSpace(s.scrub(tail))))
			case time.Since(start) >= t.Total:
				s.stop(OutTimeout, fmt.Sprintf("total timeout %s", t.Total))
			}
		}
	}
	if eof && len(bytes.TrimSpace(pending)) > 0 {
		s.onLine(s.in.Decode(pending))
	}

	out := s.outcome
	switch {
	case s.connected && (out == "" || out == OutTimeout):
		out = OutConnected
	case out != "":
	case s.verifySent && !s.changeAccepted && s.authError != "":
		out = OutChangeRejected
	case s.verifySent && !s.changeAccepted:
		out = OutChangeUnknown
	case s.authError != "" && !s.newSent:
		out = OutAuthFailed
	default:
		out = OutFailed
	}
	reason := s.reason
	if reason == "" && s.authError != "" {
		reason = s.authError
	}
	return Result{Outcome: out, Reason: reason, LoginAccepted: s.loginAccepted,
		ChangeSubmitted: s.verifySent, ChangeAccepted: s.changeAccepted, AuthError: s.authError}
}

func (s *session) addSecret(v string) {
	if len(v) >= 4 {
		s.secrets = append(s.secrets, v)
	}
}

// scrub removes every secret this conversation knows from a piece of output.
// vpncli -s echoes the lines it reads from stdin, passwords included.
func (s *session) scrub(t string) string {
	for _, x := range s.secrets {
		t = strings.ReplaceAll(t, x, "***")
	}
	if !strings.HasPrefix(strings.TrimSpace(t), ">>") {
		t = labelEchoRe.ReplaceAllString(t, "${1} ***")
	}
	return t
}

func (s *session) logf(format string, a ...any) {
	if s.in.Log != nil {
		s.in.Log(fmt.Sprintf(format, a...))
	}
}

func (s *session) stop(o Outcome, reason string) {
	if s.done {
		return
	}
	s.outcome, s.reason, s.done = o, reason, true
	s.logf("  [%s] STOP (%s): %s", time.Now().Format("15:04:05"), o, reason)
	if s.kill != nil {
		s.kill()
	}
}

func (s *session) send(value, what, label string) {
	s.logf("  [%s] prompt %q -> sending: %s", time.Now().Format("15:04:05"), label, what)
	if _, err := io.WriteString(s.w, value+"\r\n"); err != nil {
		s.stop(OutFailed, "write to vpncli: "+err.Error())
	}
}

func (s *session) acceptLogin() {
	if s.loginAccepted {
		return
	}
	s.loginAccepted = true
	if s.in.OnLoginAccepted != nil {
		s.in.OnLoginAccepted()
	}
}

func (s *session) acceptChange(why string) {
	if !s.verifySent || s.changeAccepted || s.authError != "" {
		return
	}
	s.changeAccepted = true
	s.logf("  [%s] the gateway accepted the new password (%s)", time.Now().Format("15:04:05"), why)
	if s.in.OnChangeAccepted != nil {
		s.in.OnChangeAccepted()
	}
}

func (s *session) onLine(raw string) {
	line := strings.TrimRight(stripCmdPrompt(raw), " \t\r")
	if strings.TrimSpace(line) == "" {
		return
	}
	clean := strings.TrimSpace(s.scrub(line))
	s.logf("  vpncli> %s", clean)
	low := strings.ToLower(line)
	p := s.in.Patterns
	if p.Connected.MatchString(low) {
		s.connected = true
	}
	if p.AuthError.MatchString(low) {
		s.authError = clean
	}
	if cliErrorRe.MatchString(low) {
		s.cliError = true
	}
	if s.pwdSent && s.authError == "" && (p.Connecting.MatchString(low) || p.Connected.MatchString(low)) {
		s.acceptLogin()
		s.acceptChange("it went on to establish the session")
	}
	if p.UIConflict.MatchString(low) {
		s.stop(OutUIConflict, "the client GUI holds the connect capability: exit it from the tray or run with --kill-ui")
	}
}

// onPrompt answers one prompt, or stops. It reports whether the tail was a
// prompt at all.
func (s *session) onPrompt(tail string) bool {
	label, ok := parsePrompt(tail)
	if !ok {
		return false
	}
	unknown := fmt.Sprintf("the gateway asked %q, which has no rule at this step; nothing was sent", label)
	switch s.in.Patterns.classify(label) {
	case promptYesNo:
		if !s.pwdSent || (s.newSent && !s.verifySent) || s.bannerSent {
			s.stop(OutUnknownPrompt, unknown)
			return true
		}
		if s.authError == "" {
			s.acceptLogin()
			s.acceptChange("it showed the banner")
		}
		s.bannerSent = true
		s.send("y", "banner acceptance", label)
	case promptGroup:
		if s.userSent {
			s.stop(OutUnknownPrompt, unknown)
			return true
		}
		s.send(s.in.Group, "group", label)
	case promptUser:
		if !s.userSent {
			s.userSent = true
			s.send(s.in.Username, "username", label)
			return true
		}
		switch {
		case s.verifySent && !s.changeAccepted && s.authError != "":
			s.stop(OutChangeRejected, fmt.Sprintf("the gateway refused the new password (%s) and asked for the login again", s.authError))
		case s.verifySent && !s.changeAccepted:
			s.stop(OutChangeUnknown, "after the new password the gateway asked for the login again without an error: the change may have been applied")
		case s.authError != "":
			s.stop(OutAuthFailed, fmt.Sprintf("login not accepted (%s)", s.authError))
		default:
			s.stop(OutAuthFailed, "login not accepted: the gateway asked for it again")
		}
	case promptNew:
		if !s.pwdSent {
			s.stop(OutUnknownPrompt, unknown)
			return true
		}
		if s.newSent {
			why := "the gateway asked for the new password again"
			if s.authError != "" {
				why += " (" + s.authError + ")"
			}
			s.stop(OutChangeRejected, why)
			return true
		}
		s.acceptLogin()
		if s.in.NewPassword == nil {
			s.stop(OutChangeRequired, "the gateway requires a new password and automatic generation is off")
			return true
		}
		p, err := s.in.NewPassword()
		if err != nil || p == "" {
			s.stop(OutChangeRequired, fmt.Sprintf("the gateway requires a new password, none could be prepared: %v", err))
			return true
		}
		s.newPw = p
		s.addSecret(p)
		s.newSent = true
		s.send(p, "new password", label)
	case promptVerify:
		if !s.newSent || s.verifySent {
			s.stop(OutUnknownPrompt, unknown)
			return true
		}
		s.verifySent = true
		s.send(s.newPw, "new password (confirmation)", label)
	case promptSecond:
		if !s.pwdSent || (s.newSent && !s.verifySent) {
			s.stop(OutUnknownPrompt, unknown)
			return true
		}
		if s.totpCount >= 2 {
			s.stop(OutTOTPRejected, fmt.Sprintf("the gateway asked %q a third time", label))
			return true
		}
		if s.in.TOTP == nil {
			s.stop(OutUnknownPrompt, fmt.Sprintf("the gateway asks for a second factor (%q) and no TOTP secret is stored", label))
			return true
		}
		s.acceptChange("it asked for the second factor")
		code, err := s.in.TOTP()
		if err != nil || code == "" {
			s.stop(OutFailed, fmt.Sprintf("TOTP code: %v", err))
			return true
		}
		s.addSecret(code)
		s.totpCount++
		s.send(code, "TOTP code", label)
	case promptPassword:
		if s.userSent && !s.pwdSent {
			s.pwdSent = true
			s.send(s.in.Password, "password", label)
			return true
		}
		s.stop(OutUnknownPrompt, unknown)
	default:
		s.stop(OutUnknownPrompt, unknown)
	}
	return true
}
