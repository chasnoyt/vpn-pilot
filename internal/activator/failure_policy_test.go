package activator

import (
	"context"
	"errors"
	"os/exec"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

func TestCLI_OfflinePreservesToolVerdict(t *testing.T) {
	for _, class := range []failureClass{failAuth, failConfig, failThrottled} {
		t.Run(class.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				installNetGate(t, newFakeNetGate(true))
				a := &cliActivator{name: "client", policy: newFailurePolicy(2, time.Minute, time.Hour)}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				stopped := make(chan struct{})
				close(stopped)
				done := make(chan struct{})
				go func() {
					defer close(done)
					a.handleAttemptFailure(ctx, zerolog.Nop(), nil, errors.New("tool exit"),
						class, time.Minute, false, func() {}, stopped)
				}()
				synctest.Wait()
				select {
				case <-done:
					t.Fatal("offline gate discarded tool verdict and allowed another attempt")
				default:
				}
				if class != failThrottled && a.Observe() != StateFrozen {
					t.Fatalf("state = %v, want a manual hold", a.Observe())
				}
			})
		})
	}
}

// The table itself, without processes: what each class does to the window,
// the frozen series and the next attempt.
func TestFailurePolicy_Table(t *testing.T) {
	now := time.Now()
	p := newFailurePolicy(2, time.Minute, time.Hour)

	if v := p.onFailure(failTransient, 0, now); v.kind != verdictBackoff || !v.auto {
		t.Fatalf("first transient failure: %+v, want a fast backoff", v)
	}
	// A brake refusal: not counted, does not freeze, waits what the tool said.
	if v := p.onFailure(failThrottled, 7*time.Minute, now); v.kind != verdictThrottled || v.wait != 7*time.Minute {
		t.Fatalf("throttled: %+v, want a 7m wait", v)
	}
	if got := p.window.Count(now); got != 1 {
		t.Fatalf("window after a throttled refusal = %d, want 1 (not counted)", got)
	}
	v := p.onFailure(failTransient, 0, now)
	if v.kind != verdictFrozen || !v.entering || v.wait != frozenRetryBase {
		t.Fatalf("second transient failure: %+v, want the first frozen step", v)
	}
	// Throttled inside a series keeps the series where it is.
	p.onFailure(failThrottled, 0, now)
	if v := p.onFailure(failTransient, 0, now); v.kind != verdictFrozen || v.entering || v.step != 2 {
		t.Fatalf("next transient failure in the series: %+v, want step 2", v)
	}
	// A rejected login ends the series and holds: no automatic attempt.
	if v := p.onFailure(failAuth, 0, now); v.kind != verdictHold || v.auto || p.frozen.active {
		t.Fatalf("auth: %+v (series active=%v), want a hold that ended the series", v, p.frozen.active)
	}
	if v := p.onFailure(failConfig, 0, now); v.kind != verdictHold {
		t.Fatalf("config: %+v, want a hold", v)
	}
}

func TestFailurePolicy_ThrottleWaitBounds(t *testing.T) {
	p := newFailurePolicy(10, time.Minute, 30*time.Minute)
	cases := map[time.Duration]time.Duration{
		0:                defaultRetryAfter, // the tool named no time
		time.Second:      minRetryAfter,
		10 * time.Minute: 10 * time.Minute,
		5 * time.Hour:    30 * time.Minute, // never longer than a frozen client would wait
	}
	for in, want := range cases {
		if got := p.throttleWait(in); got != want {
			t.Errorf("throttleWait(%s) = %s, want %s", in, got, want)
		}
	}
	off := newFailurePolicy(10, time.Minute, -time.Second)
	if got := off.throttleWait(5 * time.Hour); got != config.DefaultFrozenRetryMax {
		t.Errorf("opted-out series: throttleWait(5h) = %s, want the default cap", got)
	}
}

func TestClassifyCLIExit(t *testing.T) {
	exitErr := func(code string) error {
		bin, args := helperArgs("append-say-exit", filepath.Join(t.TempDir(), "x"), "-", code)
		return exec.Command(bin, args...).Run()
	}
	for code, want := range map[string]failureClass{"75": failThrottled, "77": failAuth, "78": failConfig, "1": failTransient, "4": failTransient} {
		if got := classifyCLIExit(exitErr(code)); got != want {
			t.Errorf("exit %s: class %v, want %v", code, got, want)
		}
	}
	if got := classifyCLIExit(errors.New("cli timed out after 30s")); got != failTransient {
		t.Errorf("timeout: class %v, want transient", got)
	}
}

func TestParseRetryAfter(t *testing.T) {
	for line, want := range map[string]time.Duration{
		"OpenVPN: brake; retry-after=780": 780 * time.Second,
		"RETRY-AFTER=5":                   5 * time.Second,
		"retry-after=0":                   0,
	} {
		got, ok := parseRetryAfter(line)
		if !ok || got != want {
			t.Errorf("parseRetryAfter(%q) = %s, %v; want %s", line, got, ok, want)
		}
	}
	if _, ok := parseRetryAfter("connected"); ok {
		t.Error("a line without retry-after parsed as one")
	}
}

// End to end through a real process: exit 75 with a retry-after line is a
// refusal — the next attempt comes after retry-after and nothing counts.
func TestCLI_ThrottledExitWaitsRetryAfterWithoutCounting(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()
	installCLIWatchers(t, nil)
	orig := minRetryAfter
	minRetryAfter = 100 * time.Millisecond
	t.Cleanup(func() { minRetryAfter = orig })

	file := filepath.Join(t.TempDir(), "spawns.txt")
	bin, args := helperArgs("append-say-exit", file, "OpenVPN: brake; retry-after=1", "75")
	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy: config.RunByCLI, Type: config.TypeProxy, Port: 1080, CLI: bin, ConnectArgs: args, WaitForUp: time.Second,
	}, config.Supervisor{MaxRestarts: 1, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.New(logs), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 10*time.Second, func() bool { return len(readHelperLines(t, file)) >= 2 }, "the attempt after retry-after")
	_ = a.Stop(context.Background())
	if !logs.contains("declined to try now (exit 75) — next attempt in 1s") {
		t.Errorf("log lacks the throttled verdict:\n%s", logs.String())
	}
	// MaxRestarts 1: one counted failure would have frozen it.
	if logs.contains("frozen:") {
		t.Error("a throttled refusal walked the client into Frozen")
	}
}

// Exit 77 holds the client: no automatic attempt, a needs-user alert with the
// action; a manual restart lifts the hold, clears the alert and tries at once.
func TestCLI_AuthRejectedHoldsUntilManualRestart(t *testing.T) {
	bus := events.NewBus()
	alerts := make(chan events.ConfigFinding, 8)
	stopDrain := make(chan struct{})
	defer close(stopDrain)
	go func() {
		for {
			select {
			case <-stopDrain:
				return
			case e := <-bus.Events:
				if e.Kind == events.RuntimeAlert {
					alerts <- e.RuntimeAlert
				}
			case <-bus.Logs:
			}
		}
	}()
	installCLIWatchers(t, nil)

	file := filepath.Join(t.TempDir(), "spawns.txt")
	bin, args := helperArgs("append-say-exit", file, "BRAKE: 3 auth failures in 30 min", "77")
	a, err := newCLIActivator("cli", config.ClientSpec{
		RunBy: config.RunByCLI, Type: config.TypeProxy, Port: 1080, CLI: bin, ConnectArgs: args, WaitForUp: time.Second,
	}, config.Supervisor{MaxRestarts: 10, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}

	var raised events.ConfigFinding
	select {
	case raised = <-alerts:
	case <-time.After(10 * time.Second):
		t.Fatal("no needs-user alert after exit 77")
	}
	if raised.Field != "runtime.client.cli.needs_user" || raised.Level != events.SevError || raised.Suggestion == "" {
		t.Fatalf("raised alert = %+v, want an error-level runtime.client.cli.needs_user with a CTA", raised)
	}
	if got := a.Observe(); got != StateFrozen {
		t.Fatalf("state on hold = %v, want Frozen", got)
	}
	if got := a.Hint(); got != raised.Suggestion {
		t.Errorf("Hint on hold = %q, want the alert's CTA %q", got, raised.Suggestion)
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(readHelperLines(t, file)); n != 1 {
		t.Fatalf("held client made %d attempts, want 1", n)
	}

	a.Restart()
	select {
	case cleared := <-alerts:
		if cleared.Field != raised.Field || cleared.Level != events.SevInfo {
			t.Fatalf("after restart: alert %+v, want the clear of %s", cleared, raised.Field)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("manual restart did not clear the needs-user alert")
	}
	waitFor(t, 5*time.Second, func() bool { return len(readHelperLines(t, file)) >= 2 }, "the attempt after the manual restart")
	_ = a.Stop(context.Background())
}

// The retry-after line reaches the verdict even when it is the tool's last
// output before exit (the old pipe reader could lose it to Wait).
func TestRunCLI_CapturesRetryAfterLine(t *testing.T) {
	bin, args := helperArgs("append-say-exit", filepath.Join(t.TempDir(), "x"), "brake; retry-after=42", "75")
	res, err := runCLI(context.Background(), bin, args, 10*time.Second, zerolog.Nop(), nil, "cli")
	if classifyCLIExit(err) != failThrottled {
		t.Fatalf("err = %v, want exit 75", err)
	}
	if res.retryAfter != 42*time.Second {
		t.Fatalf("retryAfter = %s, want 42s", res.retryAfter)
	}
}
