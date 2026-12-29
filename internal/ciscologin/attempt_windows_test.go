//go:build windows

package ciscologin

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

func newTestStore(t *testing.T, settings string) *Store {
	t.Helper()
	st := &Store{Dir: t.TempDir()}
	if settings == "" {
		settings = `{"Username":"` + tUser + `","Host":"vpn.example","clock_url":"local","notify":"none"}`
	}
	if err := os.WriteFile(st.path(fileSettings), []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := st.writeSecret(filePassword, tOld); err != nil {
		t.Fatal(err)
	}
	if err := st.writeSecret(fileTOTP, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"); err != nil {
		t.Fatal(err)
	}
	oldSleep, oldDecode := sleepFn, decodeOutput
	sleepFn = func(time.Duration) {}
	decodeOutput = func(b []byte) string { return string(b) } // the fake gateway speaks UTF-8
	t.Cleanup(func() { sleepFn, decodeOutput = oldSleep, oldDecode })
	return st
}

func runAttempt(t *testing.T, st *Store, script func(g *fakeGW)) (Result, bool) {
	t.Helper()
	return runAttemptAt(t, st, script, 0)
}

func runAttemptAt(t *testing.T, st *Store, script func(g *fakeGW), startAt int64) (Result, bool) {
	t.Helper()
	set, err := st.Settings()
	if err != nil {
		t.Fatal(err)
	}
	dial, _ := fakeDial(script)
	return attempt(context.Background(), st, set, dial, nil, fastTiming, startAt)
}

// gateway is a fake with an account: one valid password, optionally expired.
type gateway struct {
	valid   string
	expired bool
	// after the change form: "accept", "reject", or "vanish" (take the new
	// password and say nothing more)
	onChange string
}

func (gw *gateway) script(g *fakeGW) {
	g.preamble()
	if g.login() != gw.valid {
		g.authFailed()
		return
	}
	if !gw.expired {
		g.connected()
		return
	}
	g.say("  >> Срок действия пароля истекает; для продолжения введите новый пароль.")
	a := g.ask("Новый пароль: ")
	b := g.ask("Проверить пароль: ")
	switch {
	case a == "" || a != b || gw.onChange == "reject":
		g.say("  >> Пароль не соответствует требованиям политики.")
		g.ask("Новый пароль: ")
		g.hold()
	case gw.onChange == "vanish":
		gw.valid, gw.expired = a, false
		time.Sleep(1500 * time.Millisecond)
		g.hold()
	default:
		gw.valid, gw.expired = a, false
		g.connected()
	}
}

func mustSecret(t *testing.T, st *Store, name string) string {
	t.Helper()
	v, err := st.readSecret(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v
}

func TestAttempt_PreserveConfirmedPendingOnPromotionFailure(t *testing.T) {
	st := newTestStore(t, "")
	if err := st.writeSecret(filePending, tNew); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveState(State{TryPendingNext: true}); err != nil {
		t.Fatal(err)
	}
	// Windows allows the backup read but prevents replacing the open file.
	f, err := os.Open(st.path(filePassword))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gw := &gateway{valid: tNew, expired: true, onChange: "reject"}
	res, _ := runAttempt(t, st, gw.script)
	if !st.has(filePending) || mustSecret(t, st, filePending) != tNew {
		t.Fatal("lost the confirmed pending password after promotion failed")
	}
	if res.ChangeSubmitted || !st.LoadState().TryPendingNext {
		t.Fatal("another change was submitted or the confirmed password was deselected")
	}
}

func TestAttempt_RotatesPasswordWhenTheGatewayRequiresIt(t *testing.T) {
	st := newTestStore(t, "")
	gw := &gateway{valid: tOld, expired: true}
	res, rotated := runAttempt(t, st, gw.script)
	if res.Outcome != OutConnected || !rotated {
		t.Fatalf("outcome %s (%s), rotated %t", res.Outcome, res.Reason, rotated)
	}
	cur := mustSecret(t, st, filePassword)
	if cur != gw.valid || cur == tOld {
		t.Fatal("the stored password is not the one the gateway accepted")
	}
	if st.has(filePending) {
		t.Error("a pending password is left after an accepted change")
	}
	baks, _ := filepath.Glob(st.path(filePassword + ".bak-*"))
	if len(baks) != 1 {
		t.Fatalf("want one backup of the previous password, got %d", len(baks))
	}
	if old, err := st.readSecret(filepath.Base(baks[0])); err != nil || old != tOld {
		t.Errorf("the backup does not hold the previous password (%v)", err)
	}
	state := st.LoadState()
	if state.RotatedAt == 0 || state.RotationSeen || len(state.AuthFail) != 0 || state.LastOutcome != string(OutConnected) {
		t.Errorf("state after rotation: %+v", state)
	}
	log, err := os.ReadFile(st.path(fileLog))
	if err != nil || strings.Contains(string(log), tOld) || strings.Contains(string(log), cur) {
		t.Errorf("log missing or carries a secret (%v)", err)
	}
	if !regexp.MustCompile(`RESULT outcome=connected .*password-changed=true`).Match(log) {
		t.Errorf("no result line in the log:\n%s", log)
	}

	// The next login uses the new password and changes nothing.
	res, rotated = runAttempt(t, st, gw.script)
	if res.Outcome != OutConnected || rotated || mustSecret(t, st, filePassword) != cur {
		t.Fatalf("second login: outcome %s, rotated %t", res.Outcome, rotated)
	}
}

// The gateway takes the new password and the verdict is lost (crash, timeout).
// The candidate was saved before it was sent, so the account is recovered: one
// rejected login with the old password, then the candidate is tried and kept.
func TestAttempt_RecoversWhenTheChangeVerdictIsLost(t *testing.T) {
	st := newTestStore(t, "")
	gw := &gateway{valid: tOld, expired: true, onChange: "vanish"}
	res, rotated := runAttempt(t, st, gw.script)
	if res.Outcome != OutTimeout || rotated || !res.ChangeSubmitted {
		t.Fatalf("outcome %s, rotated %t, submitted %t", res.Outcome, rotated, res.ChangeSubmitted)
	}
	if mustSecret(t, st, filePassword) != tOld || mustSecret(t, st, filePending) != gw.valid {
		t.Fatal("after a lost verdict: current must stay, the candidate must be on disk")
	}

	res, _ = runAttempt(t, st, gw.script) // current first: rejected
	state := st.LoadState()
	if res.Outcome != OutAuthFailed || !state.TryPendingNext || len(state.AuthFail) != 1 {
		t.Fatalf("outcome %s, state %+v", res.Outcome, state)
	}

	res, rotated = runAttempt(t, st, gw.script) // the candidate: accepted and promoted
	state = st.LoadState()
	if res.Outcome != OutConnected || rotated {
		t.Fatalf("outcome %s (%s), rotated %t", res.Outcome, res.Reason, rotated)
	}
	if mustSecret(t, st, filePassword) != gw.valid || st.has(filePending) || state.TryPendingNext || len(state.AuthFail) != 0 {
		t.Fatalf("the candidate was not promoted cleanly: state %+v", state)
	}
}

func TestAttempt_ChangeRejectedKeepsTheCurrentPassword(t *testing.T) {
	st := newTestStore(t, "")
	gw := &gateway{valid: tOld, expired: true, onChange: "reject"}
	res, rotated := runAttempt(t, st, gw.script)
	state := st.LoadState()
	if res.Outcome != OutChangeRejected || rotated || st.has(filePending) ||
		mustSecret(t, st, filePassword) != tOld || len(state.AuthFail) != 1 {
		t.Fatalf("outcome %s, rotated %t, pending %t, state %+v", res.Outcome, rotated, st.has(filePending), state)
	}
}

func TestAttempt_GenerationOffHoldsAtOnce(t *testing.T) {
	st := newTestStore(t, `{"username":"`+tUser+`","host":"vpn.example","clock_url":"local","on_password_change":"stop"}`)
	gw := &gateway{valid: tOld, expired: true}
	res, rotated := runAttempt(t, st, gw.script)
	state := st.LoadState()
	if res.Outcome != OutChangeRequired || rotated || st.has(filePending) || len(state.AuthFail) != maxAuthFail {
		t.Fatalf("outcome %s, state %+v", res.Outcome, state)
	}
}

// 2026-11-17: the uplink flapped; the gateway accepted the login, then the
// channel was reset ("VPN-клиенту не удалось установить подключение"). Such
// starts filled the start brake (4 in 20 min, exit 75) and held the client for
// ~8 minutes after the network had settled. A start the gateway accepted the
// login for, with only the tunnel failing, is taken back; every start with an
// unclear or negative login verdict still counts.
func TestAttempt_TunnelOnlyFailureIsNotCountedAsAStart(t *testing.T) {
	channelFails := func(backAtPrompt bool) func(g *fakeGW) {
		return func(g *fakeGW) {
			g.preamble()
			g.login()
			g.say("  >> state: Выполняется подключение", "  >> notice: Установление сеанса связи VPN...",
				"  >> notice: Установка VPN-подключения: создание канала...",
				"  >> error: VPN-клиенту не удалось установить подключение.", "  >> state: Отключено")
			if backAtPrompt {
				g.raw("VPN> ")
			}
			g.hold()
		}
	}
	cases := []struct {
		name    string
		script  func(g *fakeGW)
		outcome Outcome
		counted bool
	}{
		{name: "login accepted, channel fails, vpncli silent (as observed)", script: channelFails(false), outcome: OutTimeout},
		{name: "login accepted, channel fails, back at the prompt", script: channelFails(true), outcome: OutFailed},
		{name: "login rejected", outcome: OutAuthFailed, counted: true,
			script: func(g *fakeGW) { g.preamble(); g.login(); g.authFailed() }},
		{name: "silence after the login: no verdict", outcome: OutTimeout, counted: true,
			script: func(g *fakeGW) { g.preamble(); g.login(); time.Sleep(1500 * time.Millisecond); g.hold() }},
		{name: "gateway unreachable: no login", outcome: OutFailed, counted: true,
			script: func(g *fakeGW) {
				g.say("  >> state: Отключено", "  >> error: Не удалось подключиться к vpn.example.")
				g.raw("VPN> ")
				g.hold()
			}},
		{name: "change verdict lost", outcome: OutTimeout, counted: true,
			script: (&gateway{valid: tOld, expired: true, onChange: "vanish"}).script},
		{name: "connected", outcome: OutConnected, counted: true,
			script: (&gateway{valid: tOld}).script},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := newTestStore(t, "")
			now := time.Now()
			earlier, start := now.Add(-5*time.Minute).Unix(), now.Unix()
			if err := st.SaveState(State{Starts: []int64{earlier, start}}); err != nil {
				t.Fatal(err)
			}
			res, _ := runAttemptAt(t, st, tc.script, start)
			if res.Outcome != tc.outcome {
				t.Fatalf("outcome %s (%s), want %s", res.Outcome, res.Reason, tc.outcome)
			}
			starts := st.LoadState().Starts
			has := func(v int64) bool {
				for _, s := range starts {
					if s == v {
						return true
					}
				}
				return false
			}
			if has(start) != tc.counted || !has(earlier) || len(starts) != map[bool]int{true: 2, false: 1}[tc.counted] {
				t.Fatalf("starts after the attempt: %v (this start %d counted %t, want %t; the earlier one must stay)", starts, start, has(start), tc.counted)
			}
			log, _ := os.ReadFile(st.path(fileLog))
			if strings.Contains(string(log), "not counted toward the start brake") == tc.counted {
				t.Errorf("log line about the start does not match counted=%t:\n%s", tc.counted, log)
			}
		})
	}
}

func TestAttempt_OneAtATime(t *testing.T) {
	st := newTestStore(t, "")
	unlock, err := st.Lock()
	if err != nil {
		t.Fatal(err)
	}
	gw := &gateway{valid: tOld}
	if res, _ := runAttempt(t, st, gw.script); res.Outcome != OutFailed || !strings.Contains(res.Reason, "another login attempt") {
		t.Fatalf("outcome %s (%s)", res.Outcome, res.Reason)
	}
	unlock()
	if res, _ := runAttempt(t, st, gw.script); res.Outcome != OutConnected {
		t.Fatalf("after unlock: %s (%s)", res.Outcome, res.Reason)
	}
}

// The store format is shared with PowerShell tools (ConvertTo-SecureString):
// a GUI autofill helper of the first installation reads the same pwd.dpapi, so
// what this package writes after a rotation must stay readable there.
func TestStore_PowerShellReadsWhatWeWrite(t *testing.T) {
	ps, err := exec.LookPath("pwsh.exe")
	if err != nil {
		if ps, err = exec.LookPath("powershell.exe"); err != nil {
			t.Skip("no PowerShell on PATH")
		}
	}
	st := newTestStore(t, "")
	const dummy = "Dummy-Secret_42"
	if err := st.writeSecret(filePending, dummy); err != nil {
		t.Fatal(err)
	}
	script := `$s = (Get-Content -LiteralPath '` + st.path(filePending) + `' -Raw).Trim() | ConvertTo-SecureString; ` +
		`[Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))`
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command", script)
	// A PSModulePath inherited from the other PowerShell edition keeps the
	// Security module (ConvertTo-SecureString) from loading.
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), "PSMODULEPATH=") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != dummy {
		t.Fatalf("PowerShell (%s) did not read the secret back: %v\n%s", ps, err, stderr.String())
	}
}

func TestStore_SecretFormatAndGuardWindow(t *testing.T) {
	st := newTestStore(t, "")
	raw, err := os.ReadFile(st.path(filePassword))
	if err != nil || !regexp.MustCompile(`^[0-9a-f]+\r\n$`).Match(raw) {
		t.Fatalf("secret file is not a hex DPAPI blob (%v)", err)
	}
	if strings.Contains(string(raw), tOld) {
		t.Fatal("the secret is stored in the clear")
	}
	now := time.Now()
	s := State{Starts: []int64{now.Add(-25 * time.Minute).Unix(), now.Add(-time.Minute).Unix()},
		AuthFail: []int64{now.Add(-31 * time.Minute).Unix(), now.Add(-29 * time.Minute).Unix(), 0}}
	s.prune(now)
	if len(s.Starts) != 1 || len(s.AuthFail) != 1 {
		t.Fatalf("prune kept starts %d, authfail %d; want 1 and 1", len(s.Starts), len(s.AuthFail))
	}
}
