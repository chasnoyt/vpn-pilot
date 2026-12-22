package activator

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/process"
)

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func shrinkFrozenRetryBase(t *testing.T, d time.Duration) {
	t.Helper()
	orig := frozenRetryBase
	frozenRetryBase = d
	t.Cleanup(func() { frozenRetryBase = orig })
}

func TestFrozenRetryDelay_FibonacciCappedAtMax(t *testing.T) {
	wantMin := []int{1, 1, 2, 3, 5, 8, 13, 21, 34, 55, 60, 60}
	for i, m := range wantMin {
		if got := frozenRetryDelay(i+1, time.Minute, time.Hour); got != time.Duration(m)*time.Minute {
			t.Errorf("attempt %d: wait %s, want %dm", i+1, got, m)
		}
	}
	// A long outage keeps the cap; the series never overflows.
	if got := frozenRetryDelay(10000, time.Minute, time.Hour); got != time.Hour {
		t.Errorf("attempt 10000: wait %s, want the 1h cap", got)
	}
}

func TestFrozenSeries_OptOutAndRestart(t *testing.T) {
	off := newFrozenSeries(-time.Second, time.Minute)
	if _, auto := off.next(); auto || !off.active {
		t.Fatalf("negative cap: auto=%v active=%v, want a frozen series without automatic attempts", auto, off.active)
	}

	s := newFrozenSeries(0, time.Minute)
	if s.max != config.DefaultFrozenRetryMax {
		t.Fatalf("unset cap = %s, want the default %s", s.max, config.DefaultFrozenRetryMax)
	}
	s.next()
	s.next()
	if w, _ := s.next(); w != 2*frozenRetryBase {
		t.Fatalf("third step: wait %s, want %s", w, 2*frozenRetryBase)
	}
	s.end()
	if w, _ := s.next(); w != frozenRetryBase {
		t.Fatalf("after end the series did not restart: wait %s, want %s", w, frozenRetryBase)
	}
}

// The 2026-10-04 incident shape: a frozen CLI client keeps trying, one
// attempt per step, each wait one Fibonacci step longer — and never through
// the fast reconnect backoff.
func TestCLI_FrozenRetriesBackOffAlongFibonacci(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()
	installCLIWatchers(t, nil) // the port never comes up
	shrinkFrozenRetryBase(t, 40*time.Millisecond)

	spec, file := spawnCountingSpec(t, 20*time.Millisecond)
	a, err := newCLIActivator("cli", spec, config.Supervisor{MaxRestarts: 2, RestartWindow: time.Minute, FrozenRetryMax: 10 * time.Second})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	act := a.(*cliActivator)
	act.policy.window.Record(time.Now()) // the first attempt's failure freezes it

	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.New(logs), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 15*time.Second, func() bool { return logs.contains("next attempt in 120ms") }, "the fourth wait (Fib(4) = 3 units)")
	_ = a.Stop(context.Background())

	for _, want := range []string{"next attempt in 40ms, then less and less often", "still failing after retry 1 — next attempt in 40ms", "still failing after retry 2 — next attempt in 80ms"} {
		if !logs.contains(want) {
			t.Errorf("log lacks %q", want)
		}
	}
	if logs.contains("CLI reconnect in") {
		t.Error("a frozen retry went through the fast reconnect backoff")
	}
	// The failing first attempt plus one per finished wait (three), at most one more in flight.
	if n := len(readHelperLines(t, file)); n < 4 || n > 5 {
		t.Errorf("connect attempts = %d, want 4", n)
	}
}

func TestCLI_FrozenSeriesEndsAfterStableUp(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()
	up := make(chan process.LinkState, 1)
	up <- process.LinkUp
	installCLIWatchers(t, []<-chan process.LinkState{make(chan process.LinkState), up})
	shrinkFrozenRetryBase(t, 20*time.Millisecond)

	spec, _ := spawnCountingSpec(t, 200*time.Millisecond)
	a, err := newCLIActivator("cli", spec, config.Supervisor{MaxRestarts: 1, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	act := a.(*cliActivator)
	act.policy.frozen.stable = 100 * time.Millisecond

	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.New(logs), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool { return logs.contains("back to normal reconnects") }, "the series ending after a stable Up")
	if got := a.Observe(); got != StateUp {
		t.Errorf("state after the series ended = %v, want Up", got)
	}
	_ = a.Stop(context.Background())
}

// A manual restart ends the series: the next failure takes the normal
// reconnect path instead of the next Fibonacci wait.
func TestCLI_ManualRestartEndsFrozenSeries(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()
	installCLIWatchers(t, nil)
	shrinkFrozenRetryBase(t, 30*time.Millisecond)

	spec, _ := spawnCountingSpec(t, 20*time.Millisecond)
	a, err := newCLIActivator("cli", spec, config.Supervisor{MaxRestarts: 2, RestartWindow: time.Minute, FrozenRetryMax: 10 * time.Second})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	a.(*cliActivator).policy.window.Record(time.Now())

	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.New(logs), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 10*time.Second, func() bool { return logs.contains("still failing after retry 1") }, "a running frozen series")
	a.Restart()
	waitFor(t, 10*time.Second, func() bool { return logs.contains("CLI reconnect in") }, "the normal reconnect path after a manual restart")
	_ = a.Stop(context.Background())
}

func TestCLI_NegativeFrozenRetryMaxKeepsFrozenUntilRestart(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()
	installCLIWatchers(t, nil)
	shrinkFrozenRetryBase(t, 10*time.Millisecond)

	spec, file := spawnCountingSpec(t, 20*time.Millisecond)
	a, err := newCLIActivator("cli", spec, config.Supervisor{MaxRestarts: 1, RestartWindow: time.Minute, FrozenRetryMax: -time.Second})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}

	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.New(logs), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return logs.contains("waiting for manual restart") }, "terminal Frozen")
	time.Sleep(300 * time.Millisecond)
	if n := len(readHelperLines(t, file)); n != 1 {
		t.Fatalf("opted-out frozen client made %d attempts, want only the one that froze it", n)
	}
	a.Restart()
	waitFor(t, 5*time.Second, func() bool { return len(readHelperLines(t, file)) >= 2 }, "the attempt after a manual restart")
	_ = a.Stop(context.Background())
}

func TestLaunch_FrozenRetriesStartTheChildAgain(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only test binary")
	}
	bus, stop := busWithDrain(t)
	defer stop()
	shrinkFrozenRetryBase(t, 30*time.Millisecond)

	a := NewLaunchInternal(LaunchParams{
		Name:            "flaky",
		Source:          events.SrcActivator,
		Path:            "cmd.exe",
		Args:            []string{"/c", "exit", "1"},
		StopSignal:      process.StopKill,
		ShutdownTimeout: time.Second,
		MaxRestarts:     1,
		RestartWindow:   time.Minute,
		FrozenRetryMax:  10 * time.Second,
	}).(*launchActivator)

	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.New(logs), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 15*time.Second, func() bool { return logs.contains("next attempt in 60ms") }, "the third wait (Fib(3) = 2 units)")
	_ = a.Stop(context.Background())
	if !logs.contains("frozen retry 2 — starting") {
		t.Error("log lacks the second frozen retry")
	}
	if logs.contains("restart in ") {
		t.Error("a frozen retry went through the fast restart backoff")
	}
	if strings.Count(logs.String(), "exited") < 3 {
		t.Error("frozen retries did not start the child")
	}
}
