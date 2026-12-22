package activator

import (
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/process"
)

func busWithDrain(t *testing.T) (*events.Bus, func()) {
	t.Helper()
	b := events.NewBus()
	stop := make(chan struct{})
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-b.Events:
			case <-b.Logs:
			}
		}
	}()
	return b, func() { close(stop) }
}

func waitFor(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for: %s", desc)
}

func TestLaunch_NormalStartThenCancel(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only test binary")
	}
	bus, stop := busWithDrain(t)
	defer stop()

	a := NewLaunchInternal(LaunchParams{
		Name:            "sleeper",
		Source:          events.SrcSingBox,
		Path:            "cmd.exe",
		Args:            []string{"/c", "ping", "-n", "60", "127.0.0.1"},
		StopSignal:      process.StopKill,
		ShutdownTimeout: 2 * time.Second,
		MaxRestarts:     10,
		RestartWindow:   time.Minute,
	})

	ctx, cancel := context.WithCancel(context.Background())
	deg, err := a.Start(ctx, zerolog.Nop(), bus)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	waitFor(t, 3*time.Second, func() bool { return a.Observe() == StateUp }, "state=Up")

	cancel()

	select {
	case <-deg:
	case <-time.After(5 * time.Second):
		t.Fatal("degraded channel not closed after ctx cancel")
	}
	if err := a.Stop(context.Background()); err != nil {
		t.Errorf("Stop: %v", err)
	}
}

func TestLaunch_FreezesAfterMaxFailures(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only test binary")
	}
	bus, stop := busWithDrain(t)
	defer stop()

	a := NewLaunchInternal(LaunchParams{
		Name:            "flaky",
		Source:          events.SrcSingBox,
		Path:            "cmd.exe",
		Args:            []string{"/c", "exit", "1"},
		StopSignal:      process.StopKill,
		ShutdownTimeout: time.Second,
		MaxRestarts:     2,
		RestartWindow:   10 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	deg, err := a.Start(ctx, zerolog.Nop(), bus)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Child exits < upDelay (it's immediate) so every attempt bumps the window.
	// After MaxRestarts=2, the next loop iter should see Tripped and enter Frozen.
	waitFor(t, 30*time.Second, func() bool { return a.Observe() == StateFrozen }, "state=Frozen")

	// Frozen must NOT close the degraded channel (orchestrator treats Frozen as a
	// client-level red state but sing-box itself shouldn't trigger a cascade).
	// Actually the launchActivator closes degraded on loop exit. In Frozen it
	// BLOCKS waiting for restartCh, so degraded stays open.
	select {
	case <-deg:
		t.Error("degraded channel closed while Frozen; expected to stay open")
	case <-time.After(100 * time.Millisecond):
	}

	cancel()
	if err := a.Stop(context.Background()); err != nil {
		t.Errorf("Stop: %v", err)
	}
}

func TestLaunch_HintOnlyWhenFrozen(t *testing.T) {
	a := NewLaunchInternal(LaunchParams{
		Name:          "x",
		Hint:          "check logs",
		MaxRestarts:   1,
		RestartWindow: time.Minute,
	}).(*launchActivator)

	if got := a.Hint(); got != "" {
		t.Errorf("hint in initial state = %q, want empty", got)
	}
	a.state.Store(int32(StateFrozen))
	if got := a.Hint(); got != "check logs" {
		t.Errorf("hint when frozen = %q, want %q", got, "check logs")
	}
}

// stubWatcher returns a WatcherFactory that hands out a fresh channel per
// attempt, pulled from channels[]. Each attempt consumes one channel; if the
// factory is called more times than channels are supplied, it returns a
// permanently blocked channel. The call count is stored in `calls`.
func stubWatcher(channels []chan process.LinkState, calls *atomic.Int32) func(context.Context) <-chan process.LinkState {
	return func(ctx context.Context) <-chan process.LinkState {
		idx := int(calls.Add(1)) - 1
		if idx < len(channels) {
			return channels[idx]
		}
		// block forever — caller will subCancel eventually
		return make(chan process.LinkState)
	}
}

func TestLaunch_WatcherDrivenUp(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only test binary")
	}
	bus, stop := busWithDrain(t)
	defer stop()

	ch := make(chan process.LinkState, 2)
	var calls atomic.Int32
	go func() {
		time.Sleep(100 * time.Millisecond)
		ch <- process.LinkUp
	}()

	a := NewLaunchInternal(LaunchParams{
		Name:            "watchful",
		Source:          events.SrcActivator,
		Path:            "cmd.exe",
		Args:            []string{"/c", "ping", "-n", "60", "127.0.0.1"},
		StopSignal:      process.StopKill,
		ShutdownTimeout: 2 * time.Second,
		MaxRestarts:     5,
		RestartWindow:   time.Minute,
		WatcherFactory:  stubWatcher([]chan process.LinkState{ch}, &calls),
		WaitForUp:       2 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := a.Start(ctx, zerolog.Nop(), bus)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	waitFor(t, 1*time.Second, func() bool { return a.Observe() == StateUp }, "state=Up via watcher")
	cancel()
	_ = a.Stop(context.Background())
}

func TestLaunch_WatcherTimeoutCountsAsFailure(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only test binary")
	}
	bus, stop := busWithDrain(t)
	defer stop()

	// Three never-signalling channels — each attempt times out.
	var calls atomic.Int32
	ch1 := make(chan process.LinkState)
	ch2 := make(chan process.LinkState)
	ch3 := make(chan process.LinkState)

	a := NewLaunchInternal(LaunchParams{
		Name:            "silent",
		Source:          events.SrcActivator,
		Path:            "cmd.exe",
		Args:            []string{"/c", "ping", "-n", "60", "127.0.0.1"},
		StopSignal:      process.StopKill,
		ShutdownTimeout: 2 * time.Second,
		MaxRestarts:     2,
		RestartWindow:   30 * time.Second,
		WatcherFactory:  stubWatcher([]chan process.LinkState{ch1, ch2, ch3}, &calls),
		WaitForUp:       200 * time.Millisecond,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := a.Start(ctx, zerolog.Nop(), bus)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	waitFor(t, 30*time.Second, func() bool { return a.Observe() == StateFrozen }, "state=Frozen after repeated wait_for_up timeouts")
	cancel()
	_ = a.Stop(context.Background())
}

func TestLaunch_WatcherDownKillsRunner(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows-only test binary")
	}
	bus, stop := busWithDrain(t)
	defer stop()

	ch := make(chan process.LinkState, 4)
	ch <- process.LinkUp
	// Second attempt: block forever so we don't loop past this.
	ch2 := make(chan process.LinkState)
	var calls atomic.Int32

	go func() {
		time.Sleep(300 * time.Millisecond)
		ch <- process.LinkDown
	}()

	start := time.Now()
	a := NewLaunchInternal(LaunchParams{
		Name:            "bouncy",
		Source:          events.SrcActivator,
		Path:            "cmd.exe",
		Args:            []string{"/c", "ping", "-n", "60", "127.0.0.1"},
		StopSignal:      process.StopKill,
		ShutdownTimeout: 2 * time.Second,
		MaxRestarts:     5,
		RestartWindow:   time.Minute,
		WatcherFactory:  stubWatcher([]chan process.LinkState{ch, ch2}, &calls),
		WaitForUp:       2 * time.Second,
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := a.Start(ctx, zerolog.Nop(), bus)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Wait until second attempt begins (calls >= 2) — proves the first runner
	// was killed well before the 60s ping would have naturally exited.
	waitFor(t, 10*time.Second, func() bool { return calls.Load() >= 2 }, "second watcher attempt opened")
	if elapsed := time.Since(start); elapsed > 30*time.Second {
		t.Fatalf("runner not killed on LinkDown: elapsed %s", elapsed)
	}
	cancel()
	_ = a.Stop(context.Background())
}

func TestLaunch_NoWatcherPreservesSingBoxPath(t *testing.T) {
	// Constructing without WatcherFactory must leave watcherMode off and use
	// the 500ms upDelay. Covered end-to-end by TestLaunch_NormalStartThenCancel
	// above; this test is a structural guard — if someone flips the default,
	// they'll see it here.
	a := NewLaunchInternal(LaunchParams{
		Name:          "sb",
		MaxRestarts:   1,
		RestartWindow: time.Minute,
	}).(*launchActivator)
	if a.params.WatcherFactory != nil {
		t.Error("default WatcherFactory should be nil")
	}
}

func TestFactoryLaunch_ConstructsFromSpec(t *testing.T) {
	spec := config.ClientSpec{
		RunBy: config.RunByMaster,
		Type:  config.TypeProxy,
		Path:  "C:/nope/karing.exe",
		Port:  7890,
		Stop:  config.StopKill,
		Hint:  "launch karing",
	}
	defs := config.Supervisor{
		ShutdownTimeout: 5 * time.Second,
		MaxRestarts:     3,
		RestartWindow:   time.Minute,
	}
	a, err := newLaunchActivator("karing", spec, defs)
	if err != nil {
		t.Fatalf("newLaunchActivator: %v", err)
	}
	la := a.(*launchActivator)
	if la.params.WatcherFactory == nil {
		t.Error("proxy spec should install a WatcherFactory")
	}
	if la.params.StopSignal != process.StopKill {
		t.Error("stop: kill not propagated")
	}
	if la.params.Source != events.SrcActivator {
		t.Error("client launch should use SrcActivator")
	}
	if la.params.Hint != "launch karing" {
		t.Error("hint not propagated")
	}
}

func TestFactoryLaunch_PathRequired(t *testing.T) {
	_, err := newLaunchActivator("x", config.ClientSpec{
		RunBy: config.RunByMaster,
		Type:  config.TypeProxy,
		Port:  1,
	}, config.Supervisor{})
	if err == nil {
		t.Fatal("expected error for missing path")
	}
}

func TestFactoryLaunch_TunnelRequiresAdapter(t *testing.T) {
	_, err := newLaunchActivator("x", config.ClientSpec{
		RunBy: config.RunByMaster,
		Type:  config.TypeTunnel,
		Path:  "C:/x.exe",
	}, config.Supervisor{})
	if err == nil {
		t.Fatal("expected error for tunnel without adapter")
	}
}

func TestFactoryLaunch_ProxyRequiresPort(t *testing.T) {
	_, err := newLaunchActivator("x", config.ClientSpec{
		RunBy: config.RunByMaster,
		Type:  config.TypeProxy,
		Path:  "C:/x.exe",
	}, config.Supervisor{})
	if err == nil {
		t.Fatal("expected error for proxy without port")
	}
}

func TestFactoryLaunch_RegisteredInFactories(t *testing.T) {
	if _, ok := Factories[config.RunByMaster]; !ok {
		t.Fatal("run_by=master factory not registered in Factories")
	}
}

func TestLaunch_FrozenDefaultHint(t *testing.T) {
	a := NewLaunchInternal(LaunchParams{
		Name:          "sing-box",
		MaxRestarts:   1,
		RestartWindow: time.Minute,
	}).(*launchActivator)

	a.state.Store(int32(StateFrozen))
	if got := a.Hint(); got == "" {
		t.Error("default hint should not be empty")
	}
}

// TestFactoryLaunch_AdapterWatcherOpUp verifies that a tunnel launch client
// with AdapterWatcher=true routes through WatchAdapterUp (layer 2) and not
// WatchAdapter (layer 1). Swaps the package-level watcher seams for counters
// and invokes the factory-built WatcherFactory once.
func TestFactoryLaunch_AdapterWatcherOpUp(t *testing.T) {
	origUp, origPresent := watchAdapterUpFn, watchAdapterFn
	defer func() { watchAdapterUpFn, watchAdapterFn = origUp, origPresent }()

	var upCalls, presentCalls int
	stub := func(target *int) func(context.Context, string, time.Duration) <-chan process.LinkState {
		return func(ctx context.Context, _ string, _ time.Duration) <-chan process.LinkState {
			*target++
			ch := make(chan process.LinkState)
			go func() {
				<-ctx.Done()
				close(ch)
			}()
			return ch
		}
	}
	watchAdapterUpFn = stub(&upCalls)
	watchAdapterFn = stub(&presentCalls)

	spec := config.ClientSpec{
		RunBy:          config.RunByMaster,
		Type:           config.TypeTunnel,
		Adapter:        "nic",
		Path:           "cmd.exe",
		AdapterWatcher: true,
	}
	act, err := newLaunchActivator("t", spec, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute, ShutdownTimeout: time.Second})
	if err != nil {
		t.Fatalf("newLaunchActivator: %v", err)
	}
	la := act.(*launchActivator)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = la.params.WatcherFactory(ctx)

	if upCalls != 1 || presentCalls != 0 {
		t.Errorf("adapter_watcher=true: want 1 WatchAdapterUp, 0 WatchAdapter, got up=%d present=%d",
			upCalls, presentCalls)
	}
}

// TestFactoryLaunch_AdapterWatcherDefaultIsLayer1 confirms the default
// (AdapterWatcher unset) still uses layer-1 WatchAdapter.
func TestFactoryLaunch_AdapterWatcherDefaultIsLayer1(t *testing.T) {
	origUp, origPresent := watchAdapterUpFn, watchAdapterFn
	defer func() { watchAdapterUpFn, watchAdapterFn = origUp, origPresent }()

	var upCalls, presentCalls int
	stub := func(target *int) func(context.Context, string, time.Duration) <-chan process.LinkState {
		return func(ctx context.Context, _ string, _ time.Duration) <-chan process.LinkState {
			*target++
			ch := make(chan process.LinkState)
			go func() { <-ctx.Done(); close(ch) }()
			return ch
		}
	}
	watchAdapterUpFn = stub(&upCalls)
	watchAdapterFn = stub(&presentCalls)

	spec := config.ClientSpec{
		RunBy:   config.RunByMaster,
		Type:    config.TypeTunnel,
		Adapter: "nic",
		Path:    "cmd.exe",
	}
	act, err := newLaunchActivator("t", spec, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute, ShutdownTimeout: time.Second})
	if err != nil {
		t.Fatalf("newLaunchActivator: %v", err)
	}
	la := act.(*launchActivator)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_ = la.params.WatcherFactory(ctx)

	if upCalls != 0 || presentCalls != 1 {
		t.Errorf("default: want 0 WatchAdapterUp, 1 WatchAdapter, got up=%d present=%d",
			upCalls, presentCalls)
	}
}
