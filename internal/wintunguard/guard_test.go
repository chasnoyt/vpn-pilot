package wintunguard

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"singbox-watchdog/internal/ipnotify"
	"singbox-watchdog/internal/journal"
)

// forcePollFallback pins subscribeFn to an error so WatchRuntime takes the
// legacy polling path regardless of the process-wide adapter source state.
func forcePollFallback(g *Guard) {
	g.subscribeFn = func(context.Context) (<-chan ipnotify.Event, error) {
		return nil, ipnotify.ErrNotSupported
	}
}

// TestWatchRuntime_ReDisablesReenabledAdapter simulates Karing turning its own
// TUN adapter back on mid-session: the status probe keeps reporting "Up", so
// WatchRuntime must re-Disable it on every tick.
func TestWatchRuntime_ReDisablesReenabledAdapter(t *testing.T) {
	var mu sync.Mutex
	disableCount := 0

	g := New(nil, filepath.Join(t.TempDir(), ".karing-tun-guard.lock"))
	forcePollFallback(g)
	g.watchInterval = 5 * time.Millisecond
	g.transitioned = []string{"Karing TUN Network Adapter"}
	g.psFn = func(_ context.Context, cmd string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.Contains(cmd, "Disable-NetAdapter"):
			disableCount++
			return "", nil
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Up", nil // Karing keeps re-enabling it
		}
		t.Errorf("unexpected PS call: %q", cmd)
		return "", nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.WatchRuntime(ctx); close(done) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		c := disableCount
		mu.Unlock()
		if c >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	mu.Lock()
	c := disableCount
	mu.Unlock()
	if c < 2 {
		t.Fatalf("expected repeated re-Disable of the re-enabled adapter, got %d disable calls", c)
	}
}

// TestWatchRuntime_NoopWhenNothingTransitioned: if Acquire held nothing down
// (e.g. not elevated, or no guarded adapters), WatchRuntime must return
// immediately and never shell out.
func TestWatchRuntime_NoopWhenNothingTransitioned(t *testing.T) {
	g := New(nil, filepath.Join(t.TempDir(), ".karing-tun-guard.lock"))
	g.watchInterval = 5 * time.Millisecond
	called := false
	g.psFn = func(context.Context, string) (string, error) {
		called = true
		return "", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	g.WatchRuntime(ctx) // transitioned is empty → returns at once
	if called {
		t.Fatalf("WatchRuntime must be a no-op when nothing was transitioned")
	}
}

// TestWatchRuntime_LeavesStillDisabledAlone: when the adapter remains Disabled
// (Karing did NOT re-enable it), WatchRuntime must not issue Disable calls.
func TestWatchRuntime_LeavesStillDisabledAlone(t *testing.T) {
	var mu sync.Mutex
	disableCount := 0

	g := New(nil, filepath.Join(t.TempDir(), ".karing-tun-guard.lock"))
	forcePollFallback(g)
	g.watchInterval = 5 * time.Millisecond
	g.transitioned = []string{"Karing TUN Network Adapter"}
	g.psFn = func(_ context.Context, cmd string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.Contains(cmd, "Disable-NetAdapter"):
			disableCount++
			return "", nil
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Disabled", nil
		}
		return "", nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	g.WatchRuntime(ctx)

	mu.Lock()
	c := disableCount
	mu.Unlock()
	if c != 0 {
		t.Fatalf("WatchRuntime re-Disabled an already-Disabled adapter %d times; want 0", c)
	}
}

// B26: Acquire writes adapter_disable records, Release the matching
// adapter_enable — a crash between the two leaves the disable unmatched
// for `watchdog recover`.
func TestJournalRecordsDisableEnablePair(t *testing.T) {
	dir := t.TempDir()
	jpath := filepath.Join(dir, "journal.jsonl")
	g := New(nil, filepath.Join(dir, ".karing-tun-guard.lock"))
	g.SetJournal(journal.New(jpath))
	g.elevatedFn = func() (bool, error) { return true, nil }
	g.psFn = func(_ context.Context, cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Disable-NetAdapter"):
			return "", nil
		case strings.Contains(cmd, "Enable-NetAdapter"):
			return "", nil
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Up", nil
		}
		t.Errorf("unexpected PS call: %q", cmd)
		return "", nil
	}

	g.Acquire(context.Background(), []string{"Karing TUN Network Adapter"})

	unmatched, err := journal.ReadUnmatched(jpath)
	if err != nil {
		t.Fatal(err)
	}
	if len(unmatched) != 1 || unmatched[0].Key != "Karing TUN Network Adapter" {
		t.Fatalf("after Acquire want 1 unmatched disable, got %+v", unmatched)
	}

	g.Release()

	unmatched, err = journal.ReadUnmatched(jpath)
	if err != nil {
		t.Fatal(err)
	}
	if len(unmatched) != 0 {
		t.Fatalf("after Release journal must be matched, got %+v", unmatched)
	}
}

// B26: an adapter that was already Disabled before Acquire is not ours —
// no journal record (recover must not re-enable it).
func TestJournalSkipsPreDisabledAdapter(t *testing.T) {
	dir := t.TempDir()
	jpath := filepath.Join(dir, "journal.jsonl")
	g := New(nil, filepath.Join(dir, ".karing-tun-guard.lock"))
	g.SetJournal(journal.New(jpath))
	g.elevatedFn = func() (bool, error) { return true, nil }
	g.psFn = func(_ context.Context, cmd string) (string, error) {
		if strings.Contains(cmd, "Get-NetAdapter") {
			return "Disabled", nil
		}
		t.Errorf("unexpected PS call: %q", cmd)
		return "", nil
	}

	g.Acquire(context.Background(), []string{"Karing TUN Network Adapter"})

	unmatched, err := journal.ReadUnmatched(jpath)
	if err != nil {
		t.Fatal(err)
	}
	if len(unmatched) != 0 {
		t.Fatalf("pre-Disabled adapter must not be journaled, got %+v", unmatched)
	}
}

// ---- B83 event-driven tests -----------------------------------------

// eventGuard builds a Guard wired for the event path with short timings and
// a counting psFn. status is the value adapterStatus returns.
func eventGuard(t *testing.T, status string) (*Guard, chan ipnotify.Event, func() int) {
	t.Helper()
	var mu sync.Mutex
	disables := 0
	events := make(chan ipnotify.Event, 16)

	g := New(nil, filepath.Join(t.TempDir(), ".karing-tun-guard.lock"))
	g.transitioned = []string{"Karing TUN Network Adapter"}
	g.enabledHysteresis = 5 * time.Millisecond
	g.minReDisableInterval = 250 * time.Millisecond
	g.fallbackPollInterval = time.Hour // keep the safety tick out of event tests
	g.subscribeFn = func(context.Context) (<-chan ipnotify.Event, error) {
		return events, nil
	}
	g.luidLookupFn = func(name string) (uint64, bool) { return 42, true }
	g.psFn = func(_ context.Context, cmd string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.Contains(cmd, "Disable-NetAdapter"):
			disables++
			return "", nil
		case strings.Contains(cmd, "Get-NetAdapter"):
			return status, nil
		}
		t.Errorf("unexpected PS call: %q", cmd)
		return "", nil
	}
	return g, events, func() int {
		mu.Lock()
		defer mu.Unlock()
		return disables
	}
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool) bool {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return cond()
}

func TestWatchRuntime_EventReDisableAfterHysteresis(t *testing.T) {
	g, events, disables := eventGuard(t, "Up")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { g.WatchRuntime(ctx); close(done) }()

	events <- ipnotify.Event{LUID: 42, NotificationType: ipnotify.MibParameterNotification}

	if !waitFor(t, 2*time.Second, func() bool { return disables() == 1 }) {
		t.Fatalf("expected 1 re-Disable after hysteresis, got %d", disables())
	}
	cancel()
	<-done
}

func TestWatchRuntime_EventHysteresisGateNoActionWhenDisabled(t *testing.T) {
	g, events, disables := eventGuard(t, "Disabled")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { g.WatchRuntime(ctx); close(done) }()

	events <- ipnotify.Event{LUID: 42, NotificationType: ipnotify.MibParameterNotification}

	time.Sleep(100 * time.Millisecond)
	if got := disables(); got != 0 {
		t.Fatalf("status Disabled at confirm time must not disable, got %d", got)
	}
	cancel()
	<-done
}

func TestWatchRuntime_EventCooldownSuppressesBurst(t *testing.T) {
	g, events, disables := eventGuard(t, "Up")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { g.WatchRuntime(ctx); close(done) }()

	events <- ipnotify.Event{LUID: 42, NotificationType: ipnotify.MibParameterNotification}
	if !waitFor(t, 2*time.Second, func() bool { return disables() == 1 }) {
		t.Fatalf("first re-Disable missing")
	}
	// Burst within the cooldown window: each event re-arms hysteresis, the
	// confirm lands inside minReDisableInterval and must be skipped.
	for i := 0; i < 5; i++ {
		events <- ipnotify.Event{LUID: 42, NotificationType: ipnotify.MibAddInstance}
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	if got := disables(); got != 1 {
		t.Fatalf("cooldown must suppress the burst: want 1 disable, got %d", got)
	}
	cancel()
	<-done
}

func TestWatchRuntime_EventFilterByLUID(t *testing.T) {
	g, events, disables := eventGuard(t, "Up")
	psCalls := 0
	var mu sync.Mutex
	inner := g.psFn
	g.psFn = func(ctx context.Context, cmd string) (string, error) {
		mu.Lock()
		psCalls++
		mu.Unlock()
		return inner(ctx, cmd)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { g.WatchRuntime(ctx); close(done) }()

	events <- ipnotify.Event{LUID: 777, NotificationType: ipnotify.MibParameterNotification}

	time.Sleep(100 * time.Millisecond)
	mu.Lock()
	calls := psCalls
	mu.Unlock()
	if calls != 0 || disables() != 0 {
		t.Fatalf("unguarded LUID must be ignored: psCalls=%d disables=%d", calls, disables())
	}
	cancel()
	<-done
}

func TestWatchRuntime_EventDeleteCancelsPending(t *testing.T) {
	g, events, disables := eventGuard(t, "Up")
	g.enabledHysteresis = 150 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { g.WatchRuntime(ctx); close(done) }()

	events <- ipnotify.Event{LUID: 42, NotificationType: ipnotify.MibParameterNotification}
	time.Sleep(20 * time.Millisecond)
	events <- ipnotify.Event{LUID: 42, NotificationType: ipnotify.MibDeleteInstance}

	time.Sleep(300 * time.Millisecond)
	if got := disables(); got != 0 {
		t.Fatalf("delete event must cancel the pending confirm, got %d disables", got)
	}
	cancel()
	<-done
}

func TestWatchRuntime_EventSafetyNetTick(t *testing.T) {
	g, _, disables := eventGuard(t, "Up")
	g.fallbackPollInterval = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { g.WatchRuntime(ctx); close(done) }()

	// No events at all — the safety ticker alone must reconcile.
	if !waitFor(t, 2*time.Second, func() bool { return disables() >= 1 }) {
		t.Fatalf("safety tick did not reconcile, disables=%d", disables())
	}
	cancel()
	<-done
}

func TestWatchRuntime_SubscribeErrorFallsBackToPolling(t *testing.T) {
	var mu sync.Mutex
	disables := 0
	g := New(nil, filepath.Join(t.TempDir(), ".karing-tun-guard.lock"))
	forcePollFallback(g)
	g.watchInterval = 10 * time.Millisecond
	g.transitioned = []string{"Karing TUN Network Adapter"}
	g.psFn = func(_ context.Context, cmd string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.Contains(cmd, "Disable-NetAdapter"):
			disables++
			return "", nil
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Up", nil
		}
		return "", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { g.WatchRuntime(ctx); close(done) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		d := disables
		mu.Unlock()
		if d >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	d := disables
	mu.Unlock()
	if d < 1 {
		t.Fatalf("poll fallback did not re-Disable")
	}
	cancel()
	<-done
}

// B147: when the active profile changes, the guard lets go of the adapters of
// a client that left (re-enabling only what it disabled itself), picks up the
// new client's adapter, keeps what both profiles share, and never touches an
// adapter the user had Disabled before the session.
func TestRetargetFollowsTheActiveProfile(t *testing.T) {
	dir := t.TempDir()
	g := New(nil, filepath.Join(dir, ".karing-tun-guard.lock"))
	g.elevatedFn = func() (bool, error) { return true, nil }
	status := map[string]string{"old": "Up", "shared": "Up", "new": "Up", "user-off": "Disabled"}
	var enabled, disabled []string
	g.psFn = func(_ context.Context, cmd string) (string, error) {
		name := cmd[strings.Index(cmd, "'")+1 : strings.LastIndex(cmd, "'")]
		switch {
		case strings.Contains(cmd, "Disable-NetAdapter"):
			disabled = append(disabled, name)
			status[name] = "Disabled"
		case strings.Contains(cmd, "Enable-NetAdapter"):
			enabled = append(enabled, name)
			status[name] = "Up"
		case strings.Contains(cmd, "Get-NetAdapter"):
			return status[name], nil
		}
		return "", nil
	}

	g.Acquire(context.Background(), []string{"old", "shared", "user-off"})
	disabled = nil
	g.Retarget(context.Background(), []string{"shared", "new"})

	if strings.Join(enabled, ",") != "old" {
		t.Fatalf("re-enabled %v, want only the adapter of the client that left (old)", enabled)
	}
	if strings.Join(disabled, ",") != "new" {
		t.Fatalf("disabled %v, want only the new client's adapter", disabled)
	}
	if strings.Join(g.transitioned, ",") != "shared,new" {
		t.Fatalf("held set = %v, want [shared new]", g.transitioned)
	}
	if status["user-off"] != "Disabled" {
		t.Fatal("an adapter the user disabled before the session must stay Disabled")
	}
}
