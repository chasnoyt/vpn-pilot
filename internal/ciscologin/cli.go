// Package ciscologin signs Cisco Secure Client (AnyConnect) in through
// `vpncli -s connect` for a run_by=cli client: saved password, TOTP, and the
// gateway's password-change form.
//
// It answers each prompt by its label, never by position, and when the gateway
// requires a new password it generates one, stores it, submits it and uses it
// from then on — so an expiring password no longer takes the client down
// (B261; the incident of 2026-11-15 is described in session.go).
//
// The same code is `bin/cisco-login.exe` and `watchdog.exe cisco-login`.
// Account data lives in a store directory outside the repository (store.go).
// Exit codes follow the supervisor's failure policy: 75, 77, 78 (connect.go).
package ciscologin

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

const usage = `cisco-login - sign Cisco Secure Client in through vpncli, by the gateway's prompts

  connect     [--store DIR] [--detach] [--kill-ui] [--timeout 150s]
              --detach   supervisor mode: check, start a hidden worker, return at once
                         (the supervisor takes "up" from the adapter)
              --kill-ui  end the client GUI first (it holds the connect capability)
  disconnect  [--store DIR]
  state       [--store DIR]
  status      [--store DIR]       what the store holds, guard counters, last attempt (no secrets)
  init        [--store DIR] --host H --username U [--group G] [--vpncli PATH] [--force]
  set-password [--store DIR]      type the current password (hidden), e.g. after an admin reset
  set-totp    [--store DIR]       type the TOTP secret: base32 or an otpauth:// URI (hidden)
  password    [--store DIR] --copy [--clear-after 45s]   current password -> clipboard
  totp        [--store DIR] [--at UNIX]                  current code, to compare with an authenticator

Default store: %LOCALAPPDATA%\vpn-pilot\cisco-login (or $VPN_PILOT_CISCO_STORE).
When the gateway requires a new password, connect generates one, stores it and goes on
("on_password_change": "stop" in config.json turns that off).
Exit codes of connect: 0 ok, 75 declined for now (retry-after=<s>), 77 login rejected,
78 not usable as configured, 1 any other failure.
`

// Main runs the tool. prefix is what precedes the subcommand when the tool is
// reached through another binary (watchdog.exe cisco-login ...): the detached
// worker is started the same way.
func Main(prefix, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return ExitUsage
	}
	sub, rest := args[0], args[1:]
	switch sub {
	case "connect":
		return cmdConnect(prefix, rest, stdout, stderr)
	case "disconnect":
		return cmdVpncli("disconnect", rest, stdout, stderr, 60*time.Second)
	case "state":
		return cmdVpncli("state", rest, stdout, stderr, 20*time.Second)
	case "status":
		return cmdStatus(rest, stdout, stderr)
	case "init":
		return cmdInit(rest, stdout, stderr)
	case "set-password":
		return cmdSetPassword(rest, stdout, stderr)
	case "set-totp":
		return cmdSetTOTP(rest, stdout, stderr)
	case "password":
		return cmdPassword(rest, stdout, stderr)
	case "totp":
		return cmdTOTP(rest, stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return ExitOK
	}
	fmt.Fprintf(stderr, "cisco-login: unknown command %q\n%s", sub, usage)
	return ExitUsage
}

func newFlags(name string, stderr io.Writer) (*flag.FlagSet, *string) {
	fs := flag.NewFlagSet("cisco-login "+name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	return fs, fs.String("store", DefaultStoreDir(), "account store directory")
}

func cmdConnect(prefix, args []string, stdout, stderr io.Writer) int {
	fs, dir := newFlags("connect", stderr)
	detach := fs.Bool("detach", false, "check, start a hidden worker, return at once")
	worker := fs.Bool("worker", false, "internal: the hidden worker")
	startAt := fs.Int64("start-at", 0, "internal: the guard start the worker was charged with")
	killUI := fs.Bool("kill-ui", false, "end the client GUI first")
	total := fs.Duration("timeout", 150*time.Second, "bound of one conversation")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	st := &Store{Dir: *dir}
	set, err := st.Settings()
	if err != nil {
		fmt.Fprintln(stdout, "cisco-login:", err)
		return ExitToolConfig
	}
	if !st.has(filePassword) {
		fmt.Fprintf(stdout, "cisco-login: no password in %s - run `cisco-login set-password --store \"%s\"`\n", st.Dir, st.Dir)
		return ExitToolConfig
	}
	if vpnConnected(set) {
		fmt.Fprintln(stdout, "already connected (vpncli state)")
		return ExitOK
	}
	if *worker {
		res, rotated := attempt(context.Background(), st, set, dialVpncli(set), io.Discard, Timing{Total: *total}, *startAt)
		if rotated {
			notifyRotation(st, set, prefix)
		}
		if res.Outcome == OutConnected {
			return ExitOK
		}
		return ExitFailed
	}

	now := time.Now()
	state := st.LoadState()
	state.prune(now)
	if n := len(state.AuthFail); n >= maxAuthFail {
		fmt.Fprintf(stdout, "BRAKE: %d rejected logins within %s - not trying (account lockout guard); last: %s%s; log %s\n",
			n, authFailWindow, state.LastOutcome, reasonSuffix(state.LastReason), st.path(fileLog))
		return ExitAuthRejected
	}
	if st.locked() {
		fmt.Fprintln(stdout, "a login attempt is already running - its result decides")
		return ExitOK
	}
	if len(state.Starts) >= maxStarts {
		oldest := state.Starts[0]
		for _, t := range state.Starts {
			if t < oldest {
				oldest = t
			}
		}
		after := int64(startsWindow.Seconds()) - (now.Unix() - oldest) + 1
		if after < 1 {
			after = 1
		}
		fmt.Fprintf(stdout, "BRAKE: %d starts within %s - pausing; retry-after=%d; log %s\n", len(state.Starts), startsWindow, after, st.path(fileLog))
		return ExitThrottled
	}
	state.Starts = append(state.Starts, now.Unix())
	if err := st.SaveState(state); err != nil {
		fmt.Fprintln(stdout, "cisco-login: guard state not saved:", err)
	}
	if state.RotatedAt > 0 && !state.RotationSeen {
		fmt.Fprintf(stdout, "note: the VPN password was changed automatically on %s; `cisco-login password --copy` puts it on the clipboard\n",
			time.Unix(state.RotatedAt, 0).Format("2006-01-02 15:04"))
	}
	uiNames := []string{"csc_ui.exe", "vpnui.exe"}
	if *killUI {
		if n := terminateByName(uiNames...); n > 0 {
			fmt.Fprintln(stdout, "client GUI ended (--kill-ui)")
			time.Sleep(2 * time.Second)
		}
	} else if runningByName(uiNames...) {
		fmt.Fprintln(stdout, "the client GUI is running: vpncli connect will be refused (use --kill-ui)")
	}

	if *detach {
		self, err := os.Executable()
		if err != nil {
			fmt.Fprintln(stdout, "cisco-login: cannot find own path:", err)
			return ExitToolConfig
		}
		wargs := append(append([]string{}, prefix...), "connect", "--worker", "--store", st.Dir, "--timeout", total.String(),
			"--start-at", strconv.FormatInt(now.Unix(), 10))
		cmd := exec.Command(self, wargs...)
		cmd.SysProcAttr = detachedProc()
		if err := cmd.Start(); err != nil {
			fmt.Fprintln(stdout, "cisco-login: cannot start the worker:", err)
			return ExitFailed
		}
		pid := cmd.Process.Pid
		_ = cmd.Process.Release()
		fmt.Fprintf(stdout, "login worker started (pid %d); the result shows on the adapter, log %s\n", pid, st.path(fileLog))
		return ExitOK
	}

	res, rotated := attempt(context.Background(), st, set, dialVpncli(set), stdout, Timing{Total: *total}, now.Unix())
	if rotated {
		fmt.Fprintf(stdout, "The password was changed. Copy it: cisco-login password --copy --store \"%s\"\n", st.Dir)
	}
	switch res.Outcome {
	case OutConnected:
		return ExitOK
	case OutUnknownPrompt:
		return ExitToolConfig
	case OutChangeRequired:
		return ExitAuthRejected
	}
	after := st.LoadState()
	after.prune(time.Now())
	if len(after.AuthFail) >= maxAuthFail {
		return ExitAuthRejected
	}
	return ExitFailed
}

// notifyRotation tells the person at the desktop: other places that use the
// account (mail on a phone, web sign-ins) now need the new password.
func notifyRotation(st *Store, set Settings, prefix []string) {
	if strings.EqualFold(set.Notify, "none") || !interactiveSession() {
		return
	}
	self := "cisco-login.exe"
	if len(prefix) > 0 {
		self = "watchdog.exe " + strings.Join(prefix, " ")
	}
	messageBox("vpn-pilot: VPN password changed", fmt.Sprintf(
		"The VPN gateway %s required a new password for %s.\n\n"+
			"vpn-pilot generated one, the gateway accepted it, and it is stored for the next logins. "+
			"Other places that use this account (mail on a phone, web sign-ins) need the new password.\n\n"+
			"Copy it to the clipboard:\n  %s password --copy --store \"%s\"",
		set.Host, set.Username, self, st.Dir))
}

// cmdVpncli passes one plain vpncli command through (state, disconnect).
func cmdVpncli(command string, args []string, stdout, stderr io.Writer, timeout time.Duration) int {
	fs, dir := newFlags(command, stderr)
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	st := &Store{Dir: *dir}
	set, err := st.Settings()
	if err != nil {
		fmt.Fprintln(stdout, "cisco-login:", err)
		return ExitToolConfig
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, set.vpncliPath(), command)
	cmd.SysProcAttr = hiddenProc()
	out, err := cmd.Output()
	for _, line := range strings.Split(decodeANSI(out), "\n") {
		if line = strings.TrimSpace(stripCmdPrompt(line)); line != "" {
			fmt.Fprintln(stdout, line)
		}
	}
	if err != nil {
		fmt.Fprintf(stdout, "cisco-login: vpncli %s: %v\n", command, err)
		return ExitFailed
	}
	return ExitOK
}

func cmdStatus(args []string, stdout, stderr io.Writer) int {
	fs, dir := newFlags("status", stderr)
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	st := &Store{Dir: *dir}
	fmt.Fprintln(stdout, "store:", st.Dir)
	set, err := st.Settings()
	if err != nil {
		fmt.Fprintln(stdout, "settings:", err)
		return ExitToolConfig
	}
	cli := set.vpncliPath()
	found := "missing"
	if _, err := os.Stat(cli); err == nil {
		found = "found"
	}
	fmt.Fprintf(stdout, "host: %s  username: %s  group: %s\nvpncli: %s (%s)\n", set.Host, set.Username, orDash(set.Group), cli, found)
	secret := func(name string) string {
		if !st.has(name) {
			return "none"
		}
		fi, _ := os.Stat(st.path(name))
		if _, err := st.readSecret(name); err != nil {
			return "PRESENT BUT UNREADABLE: " + err.Error()
		}
		return "stored, decrypts, written " + fi.ModTime().Format("2006-01-02 15:04")
	}
	fmt.Fprintln(stdout, "password:", secret(filePassword))
	fmt.Fprintln(stdout, "pending password:", secret(filePending))
	if key, meta, ok, err := st.TOTP(); err != nil {
		fmt.Fprintln(stdout, "totp: UNREADABLE:", err)
	} else if ok {
		fmt.Fprintf(stdout, "totp: stored, %d-byte key, %d digits / %d s\n", len(key), meta.Digits, meta.Period)
	} else {
		fmt.Fprintln(stdout, "totp: none")
	}
	onChange := "generate (length " + strconv.Itoa(set.passwordLength()) + ")"
	if !set.generates() {
		onChange = "stop"
	}
	fmt.Fprintf(stdout, "on_password_change: %s  notify: %s\n", onChange, orDefault(set.Notify, "dialog"))
	state := st.LoadState()
	state.prune(time.Now())
	fmt.Fprintf(stdout, "guard: starts %d/%d in %s, rejected logins %d/%d in %s, try pending next: %t\n",
		len(state.Starts), maxStarts, startsWindow, len(state.AuthFail), maxAuthFail, authFailWindow, state.TryPendingNext)
	if state.LastAt > 0 {
		fmt.Fprintf(stdout, "last attempt: %s %s%s\n", time.Unix(state.LastAt, 0).Format("2006-01-02 15:04:05"), state.LastOutcome, reasonSuffix(state.LastReason))
	}
	if state.RotatedAt > 0 {
		seen := "not copied yet"
		if state.RotationSeen {
			seen = "copied"
		}
		fmt.Fprintf(stdout, "last automatic password change: %s (%s)\n", time.Unix(state.RotatedAt, 0).Format("2006-01-02 15:04"), seen)
	}
	return ExitOK
}

func orDash(s string) string { return orDefault(s, "-") }

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

func cmdInit(args []string, stdout, stderr io.Writer) int {
	fs, dir := newFlags("init", stderr)
	host := fs.String("host", "", "gateway host name")
	user := fs.String("username", "", "account name")
	group := fs.String("group", "", "tunnel group, sent only if the gateway asks")
	cli := fs.String("vpncli", "", "path to vpncli.exe (default: the standard install)")
	force := fs.Bool("force", false, "overwrite an existing config.json")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if *host == "" || *user == "" {
		fmt.Fprintln(stderr, "cisco-login init: --host and --username are required")
		return ExitUsage
	}
	st := &Store{Dir: *dir}
	if st.has(fileSettings) && !*force {
		fmt.Fprintf(stderr, "cisco-login init: %s exists (use --force to overwrite)\n", st.path(fileSettings))
		return ExitFailed
	}
	if err := os.MkdirAll(st.Dir, 0o700); err != nil {
		fmt.Fprintln(stderr, "cisco-login init:", err)
		return ExitFailed
	}
	b, _ := json.MarshalIndent(Settings{Username: *user, Group: *group, Host: *host, VpnCli: *cli}, "", "  ")
	if err := writeFileAtomic(st.path(fileSettings), b); err != nil {
		fmt.Fprintln(stderr, "cisco-login init:", err)
		return ExitFailed
	}
	fmt.Fprintf(stdout, "wrote %s\nnext: cisco-login set-password --store \"%s\" (and set-totp if the gateway asks for a code)\n", st.path(fileSettings), st.Dir)
	return ExitOK
}

func cmdSetPassword(args []string, stdout, stderr io.Writer) int {
	fs, dir := newFlags("set-password", stderr)
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	st := &Store{Dir: *dir}
	if _, err := st.Settings(); err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitToolConfig
	}
	p1, err := readHidden("Password (hidden): ")
	if err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitFailed
	}
	p2, err := readHidden("Once more: ")
	if err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitFailed
	}
	if p1 != p2 {
		fmt.Fprintln(stderr, "cisco-login: the two entries differ - nothing stored")
		return ExitFailed
	}
	if err := validTypedPassword(p1); err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitFailed
	}
	if st.has(filePassword) {
		if old, err := os.ReadFile(st.path(filePassword)); err == nil {
			_ = os.WriteFile(st.path(filePassword+".bak-"+time.Now().Format("2006-01-02_150405")), old, 0o600)
		}
	}
	if err := st.writeSecret(filePassword, p1); err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitFailed
	}
	_ = os.Remove(st.path(filePending))
	state := st.LoadState()
	state.AuthFail, state.TryPendingNext = nil, false
	_ = st.SaveState(state)
	fmt.Fprintln(stdout, "password stored; guard counters cleared")
	return ExitOK
}

func cmdSetTOTP(args []string, stdout, stderr io.Writer) int {
	fs, dir := newFlags("set-totp", stderr)
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	st := &Store{Dir: *dir}
	if _, err := st.Settings(); err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitToolConfig
	}
	raw, err := readHidden("TOTP secret, base32 or otpauth:// (hidden): ")
	if err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitFailed
	}
	key, err := DecodeTOTPSecret(raw)
	if err != nil || len(key) < 10 {
		fmt.Fprintf(stderr, "cisco-login: not a usable TOTP secret (%v, %d bytes)\n", err, len(key))
		return ExitFailed
	}
	meta := totpMeta{Digits: 6, Period: 30}
	secret := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(secret), "otpauth://") {
		u, err := url.Parse(secret)
		if err != nil {
			fmt.Fprintln(stderr, "cisco-login:", err)
			return ExitFailed
		}
		q := u.Query()
		secret = q.Get("secret")
		if n, err := strconv.Atoi(q.Get("digits")); err == nil && n > 0 {
			meta.Digits = n
		}
		if n, err := strconv.Atoi(q.Get("period")); err == nil && n > 0 {
			meta.Period = n
		}
		meta.Algorithm = q.Get("algorithm")
	}
	if err := st.writeSecret(fileTOTP, secret); err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitFailed
	}
	b, _ := json.MarshalIndent(meta, "", "  ")
	if err := writeFileAtomic(st.path(fileTOTPMeta), b); err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitFailed
	}
	fmt.Fprintf(stdout, "TOTP secret stored (%d-byte key, %d digits / %d s); compare `cisco-login totp` with the authenticator\n", len(key), meta.Digits, meta.Period)
	return ExitOK
}

func cmdPassword(args []string, stdout, stderr io.Writer) int {
	fs, dir := newFlags("password", stderr)
	doCopy := fs.Bool("copy", false, "put the current password on the clipboard")
	clearAfter := fs.Duration("clear-after", 45*time.Second, "empty the clipboard after this long (0 = leave it)")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	if !*doCopy {
		fmt.Fprintln(stderr, "cisco-login password: the password is never printed; use --copy")
		return ExitUsage
	}
	st := &Store{Dir: *dir}
	p, err := st.readSecret(filePassword)
	if err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitFailed
	}
	if err := setClipboard(p); err != nil {
		fmt.Fprintln(stderr, "cisco-login: clipboard:", err)
		return ExitFailed
	}
	state := st.LoadState()
	if state.RotatedAt > 0 && !state.RotationSeen {
		state.RotationSeen = true
		_ = st.SaveState(state)
	}
	if *clearAfter <= 0 {
		fmt.Fprintln(stdout, "password copied to the clipboard")
		return ExitOK
	}
	fmt.Fprintf(stdout, "password copied to the clipboard; it is emptied in %s (Ctrl+C keeps it)\n", *clearAfter)
	time.Sleep(*clearAfter)
	if err := setClipboard(""); err != nil {
		fmt.Fprintln(stderr, "cisco-login: clipboard not emptied:", err)
		return ExitFailed
	}
	fmt.Fprintln(stdout, "clipboard emptied")
	return ExitOK
}

func cmdTOTP(args []string, stdout, stderr io.Writer) int {
	fs, dir := newFlags("totp", stderr)
	at := fs.Int64("at", 0, "unix time to compute the code for (default: now, by the gateway's clock)")
	if err := fs.Parse(args); err != nil {
		return ExitUsage
	}
	st := &Store{Dir: *dir}
	set, err := st.Settings()
	if err != nil {
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitToolConfig
	}
	key, meta, ok, err := st.TOTP()
	if err != nil || !ok {
		if err == nil {
			err = errors.New("no TOTP secret in the store")
		}
		fmt.Fprintln(stderr, "cisco-login:", err)
		return ExitFailed
	}
	t := *at
	if t == 0 {
		skew, _ := clockSkew(set, st.LoadState().SkewSec)
		t = time.Now().Unix() + skew
	}
	fmt.Fprintln(stdout, TOTPCode(key, t, meta.Digits, meta.Period, meta.Algorithm))
	return ExitOK
}
