package ciscologin

import (
	"bufio"
	"context"
	"io"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	tUser  = "user1"
	tGroup = "Group_2fa"
	tOld   = "old-PW-1!x"
	tNew   = "new-PW-2!y"
)

var fastTiming = Timing{PromptQuiet: 15 * time.Millisecond, SettleUp: 20 * time.Millisecond,
	SettleError: 30 * time.Millisecond, SettleSilent: 80 * time.Millisecond,
	Idle: 600 * time.Millisecond, Total: 10 * time.Second}

type sent struct{ prompt, value string }

// fakeGW plays vpncli -s: prompts without a newline, and an echo of every
// line it reads (the worst case: passwords too).
type fakeGW struct {
	out *io.PipeWriter
	in  *bufio.Reader
	mu  sync.Mutex
	got []sent
}

func (g *fakeGW) raw(s string) { _, _ = io.WriteString(g.out, s) }

func (g *fakeGW) say(lines ...string) {
	for _, l := range lines {
		g.raw(l + "\r\n")
	}
}

func (g *fakeGW) read(prompt string) string {
	v, err := g.in.ReadString('\n')
	if err != nil {
		return ""
	}
	v = strings.TrimRight(v, "\r\n")
	g.mu.Lock()
	g.got = append(g.got, sent{strings.TrimSpace(prompt), v})
	g.mu.Unlock()
	return v
}

func (g *fakeGW) ask(prompt string) string {
	g.raw(prompt)
	v := g.read(prompt)
	g.say(v)
	return v
}

func (g *fakeGW) hold() { _, _ = io.Copy(io.Discard, g.in) }

func (g *fakeGW) preamble() {
	g.say("Cisco Secure Client (version 5.1.9.113) .", "", "  >> state: Отключено")
	g.raw("VPN> ")
	g.say("  >> notice: Готово к подключению.")
	g.raw("VPN> ")
	g.say("  >> registered with local VPN subsystem.")
	g.raw("VPN> ")
	time.Sleep(45 * time.Millisecond) // longer than PromptQuiet: a bare command prompt is not a question
	g.say("", "  >> contacting host (vpn.example) for login information...",
		"  >> Введите имя пользователя и пароль.", "Группа: "+tGroup)
}

// login is the first form as the first installation's gateway shows it.
func (g *fakeGW) login() (password string) {
	g.ask("Имя пользователя: [" + tUser + "] ")
	password = g.ask("Password: ")
	g.ask("Второй пароль: ")
	return password
}

func (g *fakeGW) connected() {
	g.say("  >> state: Выполняется подключение", "  >> notice: Установление сеанса связи VPN...", "  >> state: Подключено")
	g.raw("VPN> ")
	g.hold()
}

func (g *fakeGW) authFailed() {
	g.say("  >> Ошибка аутентификации.")
	g.ask("Имя пользователя: [" + tUser + "] ")
	g.hold()
}

func fakeDial(script func(g *fakeGW)) (dialFunc, *fakeGW) {
	g := &fakeGW{}
	return func(context.Context) (*transport, error) {
		outR, outW := io.Pipe()
		inR, inW := io.Pipe()
		g.out, g.in = outW, bufio.NewReader(inR)
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer outW.Close() //nolint:errcheck
			script(g)
		}()
		return &transport{stdout: outR, stdin: inW,
			kill: func() { _ = outW.Close(); _ = inR.Close() },
			wait: func() { _ = inR.Close(); <-done }}, nil
	}, g
}

func baseInput() Input {
	codes := []string{"123456", "654321", "111222"}
	n := 0
	return Input{Username: tUser, Group: tGroup, Password: tOld,
		NewPassword: func() (string, error) { return tNew, nil },
		TOTP: func() (string, error) {
			c := codes[n%len(codes)]
			n++
			return c, nil
		}}
}

func play(t *testing.T, in Input, script func(g *fakeGW)) (Result, []sent, string) {
	t.Helper()
	dial, g := fakeDial(script)
	tr, _ := dial(context.Background())
	var log []string
	in.Log = func(s string) { log = append(log, s) }
	if in.Timing == (Timing{}) {
		in.Timing = fastTiming
	}
	p, err := compilePatterns(nil)
	if err != nil {
		t.Fatal(err)
	}
	in.Patterns = p
	res := Run(context.Background(), in, tr.stdout, tr.stdin, tr.kill)
	tr.wait()
	return res, g.got, strings.Join(log, "\n")
}

var sixDigits = regexp.MustCompile(`^\d{6}$`)

func kinds(got []sent) string {
	var k []string
	for _, s := range got {
		switch {
		case s.value == tUser:
			k = append(k, "user")
		case s.value == tGroup:
			k = append(k, "group")
		case s.value == tOld:
			k = append(k, "old")
		case s.value == tNew:
			k = append(k, "new")
		case sixDigits.MatchString(s.value):
			k = append(k, "totp")
		case s.value == "y":
			k = append(k, "y")
		default:
			k = append(k, "other")
		}
	}
	return strings.Join(k, ",")
}

func TestRun_Conversations(t *testing.T) {
	changeForm := func(g *fakeGW, newLabel, verifyLabel string) bool {
		a := g.ask(newLabel)
		b := g.ask(verifyLabel)
		return a == tNew && b == tNew
	}
	cases := []struct {
		name     string
		mutate   func(*Input)
		script   func(g *fakeGW)
		outcome  Outcome
		kinds    string
		accepted bool
		changed  bool
	}{
		{name: "password change, wording observed on the first installation", outcome: OutConnected, kinds: "user,old,totp,new,new", accepted: true, changed: true,
			script: func(g *fakeGW) {
				g.preamble()
				g.login()
				g.say("  >> Баннер подключения", "  >> Срок действия пароля истекает; для продолжения введите новый пароль.")
				if changeForm(g, "Новый пароль: ", "Проверить пароль: ") {
					g.connected()
				} else {
					g.authFailed()
				}
			}},
		{name: "english catalog, banner after the change", outcome: OutConnected, kinds: "user,old,totp,new,new,y", accepted: true, changed: true,
			script: func(g *fakeGW) {
				g.preamble()
				g.ask("Username: [" + tUser + "] ")
				g.ask("Password: ")
				g.ask("Second Password: ")
				g.say("  >> Password change required.")
				if changeForm(g, "New Password: ", "Verify Password: ") {
					g.ask("accept? [y/n]: ")
					g.connected()
				}
			}},
		{name: "second factor as a challenge after the change", outcome: OutConnected, kinds: "user,old,new,new,totp,y", accepted: true, changed: true,
			script: func(g *fakeGW) {
				g.preamble()
				g.ask("Имя пользователя: [" + tUser + "] ")
				g.ask("Пароль: ")
				if changeForm(g, "Новый пароль: ", "Подтверждение пароля: ") {
					g.ask("Ответ: ")
					g.ask("accept? [y/n]: ")
					g.connected()
				}
			}},
		{name: "prompts glued together, no echo", outcome: OutConnected, kinds: "user,old,totp,new,new", accepted: true, changed: true,
			script: func(g *fakeGW) {
				g.preamble()
				for _, p := range []string{"Имя пользователя: [" + tUser + "] ", "Password: ", "Второй пароль: ", "Новый пароль: ", "Проверить пароль: "} {
					g.raw(p)
					g.read(p)
				}
				g.say("")
				g.connected()
			}},
		{name: "no change required", outcome: OutConnected, kinds: "user,old,totp,y", accepted: true,
			script: func(g *fakeGW) {
				g.preamble()
				g.login()
				g.ask("accept? [y/n]: ")
				g.connected()
			}},
		{name: "group asked", outcome: OutConnected, kinds: "group,user,old,totp", accepted: true,
			script: func(g *fakeGW) {
				g.preamble()
				g.ask("Group: [" + tGroup + "] ")
				g.login()
				g.connected()
			}},
		{name: "login rejected", outcome: OutAuthFailed, kinds: "user,old,totp",
			script: func(g *fakeGW) { g.preamble(); g.login(); g.authFailed() }},
		{name: "unknown question after the login", outcome: OutUnknownPrompt, kinds: "user,old,totp",
			script: func(g *fakeGW) { g.preamble(); g.login(); g.ask("Секретное слово: "); g.hold() }},
		{name: "bare password asked a second time", outcome: OutUnknownPrompt, kinds: "user,old,totp",
			script: func(g *fakeGW) { g.preamble(); g.login(); g.ask("Пароль: "); g.hold() }},
		{name: "new password refused by policy", outcome: OutChangeRejected, kinds: "user,old,totp,new,new", accepted: true,
			script: func(g *fakeGW) {
				g.preamble()
				g.login()
				changeForm(g, "Новый пароль: ", "Проверить пароль: ")
				g.say("  >> Пароль не соответствует требованиям политики.")
				g.ask("Новый пароль: ")
				g.hold()
			}},
		{name: "login asked again after the change, no error", outcome: OutChangeUnknown, kinds: "user,old,totp,new,new", accepted: true,
			script: func(g *fakeGW) {
				g.preamble()
				g.login()
				changeForm(g, "Новый пароль: ", "Проверить пароль: ")
				g.ask("Имя пользователя: [" + tUser + "] ")
				g.hold()
			}},
		{name: "silence after the login", outcome: OutTimeout, kinds: "user,old,totp",
			script: func(g *fakeGW) { g.preamble(); g.login(); time.Sleep(1500 * time.Millisecond); g.hold() }},
		{name: "client GUI holds the connect capability", outcome: OutUIConflict, kinds: "",
			script: func(g *fakeGW) {
				g.say("  >> state: Отключено", "  >> error: Другой экземпляр приложения получил это")
				g.raw("VPN> ")
				g.hold()
			}},
		{name: "gateway unreachable", outcome: OutFailed, kinds: "",
			script: func(g *fakeGW) {
				g.say("  >> state: Отключено", "  >> error: Не удалось подключиться к vpn.example.")
				g.raw("VPN> ")
				g.hold()
			}},
		{name: "change required, generation off", outcome: OutChangeRequired, kinds: "user,old,totp", accepted: true,
			mutate: func(in *Input) { in.NewPassword = nil },
			script: func(g *fakeGW) { g.preamble(); g.login(); g.ask("Новый пароль: "); g.hold() }},
		{name: "second factor asked, none stored", outcome: OutUnknownPrompt, kinds: "user,old",
			mutate: func(in *Input) { in.TOTP = nil },
			script: func(g *fakeGW) { g.preamble(); g.login(); g.hold() }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := baseInput()
			if tc.mutate != nil {
				tc.mutate(&in)
			}
			res, got, log := play(t, in, tc.script)
			if res.Outcome != tc.outcome {
				t.Errorf("outcome = %s (%s), want %s\n%s", res.Outcome, res.Reason, tc.outcome, log)
			}
			if k := kinds(got); k != tc.kinds {
				t.Errorf("sent = %q, want %q\n%s", k, tc.kinds, log)
			}
			if res.LoginAccepted != tc.accepted || res.ChangeAccepted != tc.changed {
				t.Errorf("login accepted %t / change accepted %t, want %t / %t", res.LoginAccepted, res.ChangeAccepted, tc.accepted, tc.changed)
			}
			for _, secret := range []string{tOld, tNew, "123456", "654321"} {
				if strings.Contains(log, secret) {
					t.Errorf("a secret is in the transcript:\n%s", strings.ReplaceAll(log, secret, "<SECRET>"))
				}
			}
			for _, s := range got {
				if s.value == tNew && !regexp.MustCompile(`Нов|New|Провер|Verify|Подтв`).MatchString(s.prompt) {
					t.Errorf("the new password went to %q", s.prompt)
				}
			}
		})
	}
}

// The candidate must exist (NewPassword returned) before the gateway is seen
// to accept it, and the login verdict comes first: the caller's bookkeeping
// of current/pending relies on that order.
func TestRun_CallbackOrder(t *testing.T) {
	var order []string
	in := baseInput()
	in.OnLoginAccepted = func() { order = append(order, "login") }
	in.NewPassword = func() (string, error) { order = append(order, "new"); return tNew, nil }
	in.OnChangeAccepted = func() { order = append(order, "change") }
	res, _, log := play(t, in, func(g *fakeGW) {
		g.preamble()
		g.login()
		g.ask("Новый пароль: ")
		g.ask("Проверить пароль: ")
		g.connected()
	})
	if got := strings.Join(order, ","); got != "login,new,change" || res.Outcome != OutConnected {
		t.Fatalf("order = %q outcome = %s\n%s", got, res.Outcome, log)
	}
}

// A stalled driver is not a silent tool. While the callback blocks for longer
// than Idle, the rest of the output is queued, so afterwards the tick and the
// output are ready together and select may take either: hence several rounds.
func TestRun_StallIsNotSilence(t *testing.T) {
	for i := 0; i < 8; i++ {
		t.Run("", func(t *testing.T) {
			t.Parallel()
			in := baseInput()
			in.OnLoginAccepted = func() { time.Sleep(fastTiming.Idle + 200*time.Millisecond) }
			res, _, log := play(t, in, func(g *fakeGW) { g.preamble(); g.login(); g.connected() })
			if res.Outcome != OutConnected || res.Reason != "" {
				t.Errorf("outcome = %s (%s), want %s\n%s", res.Outcome, res.Reason, OutConnected, log)
			}
		})
	}
}

func TestRun_ConfirmNewPassword(t *testing.T) {
	for _, label := range []string{"Confirm New Password: ", "Подтвердите новый пароль: "} {
		res, _, _ := play(t, baseInput(), func(g *fakeGW) {
			g.preamble()
			g.login()
			first := g.ask("New Password: ")
			if second := g.ask(label); first != "" && second == first {
				g.connected()
			}
		})
		if res.Outcome != OutConnected || !res.ChangeAccepted {
			t.Errorf("%q: outcome %s, change accepted %t", label, res.Outcome, res.ChangeAccepted)
		}
	}
}

func TestClassifyAndParsePrompt(t *testing.T) {
	p, err := compilePatterns(map[string][]string{"second": {"код из приложения"}})
	if err != nil {
		t.Fatal(err)
	}
	labels := map[string]promptKind{
		"Имя пользователя": promptUser, "Username": promptUser,
		"Password": promptPassword, "Пароль": promptPassword,
		"Второй пароль": promptSecond, "Second Password": promptSecond, "Ответ": promptSecond, "Answer": promptSecond, "Passcode": promptSecond,
		"Новый пароль": promptNew, "New Password": promptNew,
		"Проверить пароль": promptVerify, "Подтверждение пароля": promptVerify, "Verify Password": promptVerify,
		"accept? [y/n]": promptYesNo, "Группа": promptGroup, "Group": promptGroup,
		"Секретное слово": promptUnknown,
	}
	for label, want := range labels {
		if got := p.classify(label); got != want {
			t.Errorf("classify(%q) = %d, want %d", label, got, want)
		}
	}
	tails := map[string]string{
		"Имя пользователя: [user1] ": "Имя пользователя",
		"Password: ":            "Password",
		"accept? [y/n]: ":       "accept? [y/n]",
		"Группа: Group_2fa":     "", // a statement, not a question
		"  >> state: Отключено": "",
		"":                      "",
	}
	for tail, want := range tails {
		got, ok := parsePrompt(tail)
		if got != want || ok != (want != "") {
			t.Errorf("parsePrompt(%q) = %q, %t; want %q", tail, got, ok, want)
		}
	}
	if _, err := compilePatterns(map[string][]string{"nope": {"x"}}); err == nil {
		t.Error("an unknown prompts key must be a config error")
	}
}

func TestTOTPAndSecrets(t *testing.T) {
	key := []byte("12345678901234567890")
	for unix, want := range map[int64]string{59: "94287082", 1111111109: "07081804", 1234567890: "89005924", 2000000000: "69279037"} {
		if got := TOTPCode(key, unix, 8, 30, "SHA1"); got != want {
			t.Errorf("RFC 6238 SHA1 T=%d: %s, want %s", unix, got, want)
		}
	}
	if got := TOTPCode([]byte("12345678901234567890123456789012"), 59, 8, 30, "SHA256"); got != "46119246" {
		t.Errorf("RFC 6238 SHA256 T=59: %s", got)
	}
	if got := TOTPCode(key, 59, 6, 30, ""); got != "287082" {
		t.Errorf("6 digits T=59: %s", got)
	}
	for _, in := range []string{"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "gezd gnbv-gy3t qojq gezd gnbv gy3t qojq==", "otpauth://totp/X:u?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=6"} {
		got, err := DecodeTOTPSecret(in)
		if err != nil || string(got) != string(key) {
			t.Errorf("DecodeTOTPSecret(%q) = %q, %v", in, got, err)
		}
	}
	allowed := pwLower + pwUpper + pwDigits + pwSymbols
	for i := 0; i < 300; i++ {
		p, err := GeneratePassword(20, `CORP\ivan.petrov`)
		if err != nil {
			t.Fatal(err)
		}
		low := strings.ToLower(p)
		if len(p) != 20 || !strings.ContainsAny(p, pwLower) || !strings.ContainsAny(p, pwUpper) ||
			!strings.ContainsAny(p, pwDigits) || !strings.ContainsAny(p, pwSymbols) ||
			!strings.ContainsRune(pwLower+pwUpper, rune(p[0])) ||
			strings.Contains(low, "ivan") || strings.Contains(low, "petrov") ||
			strings.Trim(p, allowed) != "" {
			t.Fatalf("generated password breaks the policy (length %d)", len(p))
		}
	}
	if p, _ := GeneratePassword(3); len(p) != minPasswordLength {
		t.Errorf("minimum length not enforced: %d", len(p))
	}
}
