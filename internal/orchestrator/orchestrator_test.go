package orchestrator

import (
	"context"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// mockActivator is a test double that records lifecycle calls and lets tests
// drive the degraded signal manually via triggerDegrade().
type mockActivator struct {
	name    string
	startAt time.Time
	stopAt  time.Time
	degCh   chan struct{}
	stopped atomic.Bool

	mu       sync.Mutex
	state    activator.State
	stopOrd  *[]string
	stopOrdM *sync.Mutex
}

func newMockActivator(name string, stopOrd *[]string, stopOrdM *sync.Mutex) *mockActivator {
	return &mockActivator{
		name:     name,
		degCh:    make(chan struct{}),
		state:    activator.StateStarting,
		stopOrd:  stopOrd,
		stopOrdM: stopOrdM,
	}
}

func (m *mockActivator) Name() string { return m.name }
func (m *mockActivator) Observe() activator.State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}
func (m *mockActivator) Hint() string { return "" }
func (m *mockActivator) Restart()     {}

func (m *mockActivator) Start(ctx context.Context, _ zerolog.Logger, _ *events.Bus) (<-chan struct{}, error) {
	m.startAt = time.Now()
	m.mu.Lock()
	m.state = activator.StateUp
	m.mu.Unlock()
	return m.degCh, nil
}

func (m *mockActivator) Stop(_ context.Context) error {
	if m.stopped.CompareAndSwap(false, true) {
		m.stopAt = time.Now()
		if m.stopOrd != nil {
			m.stopOrdM.Lock()
			*m.stopOrd = append(*m.stopOrd, m.name)
			m.stopOrdM.Unlock()
		}
		// Close the degraded channel if it wasn't already (orchestrator's
		// watchDeg expects this).
		defer func() { _ = recover() }()
		close(m.degCh)
	}
	return nil
}

func (m *mockActivator) triggerDegrade() {
	defer func() { _ = recover() }()
	close(m.degCh)
}

// testConfig builds a minimal Config with a profile of the given client names,
// each as an attach/proxy client (adapter/port are unused because activators
// are injected via the factory seam).
func testConfig(clients []string) *config.Config {
	cmap := map[string]config.ClientSpec{}
	for i, n := range clients {
		cmap[n] = config.ClientSpec{
			RunBy: config.RunByUser,
			Type:  config.TypeProxy,
			Port:  10000 + i,
		}
	}
	return &config.Config{
		SingBox: config.SingBox{Path: "ignored", Config: "ignored"},
		Clients: cmap,
		Profiles: map[string][]string{
			"p": clients,
		},
		DefaultProfile: "p",
		Supervisor: config.Supervisor{
			ShutdownTimeout: time.Second,
			MaxRestarts:     5,
			RestartWindow:   time.Minute,
		},
	}
}

func drainBus(bus *events.Bus) (stop func()) {
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-done:
				return
			case <-bus.Events:
			case <-bus.Logs:
			}
		}
	}()
	return func() { close(done) }
}

// TestOrchestrator_StartsInParallel verifies the parallel-start invariant —
// all Activator.Start calls (clients + sing-box) happen within a tight window;
// the orchestrator does NOT wait for any client to reach Up before continuing.
func TestOrchestrator_StartsInParallel(t *testing.T) {
	cfg := testConfig([]string{"a", "b", "c"})
	bus := events.NewBus()
	stop := drainBus(bus)
	defer stop()
	cmds := events.NewCommands()

	var mu sync.Mutex
	mocks := map[string]*mockActivator{}
	o := New(cfg, bus, cmds, zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		mu.Lock()
		defer mu.Unlock()
		m := newMockActivator(name, nil, nil)
		mocks[name] = m
		return m, nil
	}
	sbMock := newMockActivator("sing-box", nil, nil)
	o.singBoxFactory = func() activator.Activator { return sbMock }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	// Wait until all four Start calls landed.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(mocks)
		mu.Unlock()
		if n == 3 && !sbMock.startAt.IsZero() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	mu.Lock()
	if len(mocks) != 3 {
		mu.Unlock()
		cancel()
		<-done
		t.Fatalf("expected 3 client activators built, got %d", len(mocks))
	}
	// All start times must fall within a tight window.
	var earliest, latest time.Time
	for _, m := range mocks {
		if earliest.IsZero() || m.startAt.Before(earliest) {
			earliest = m.startAt
		}
		if m.startAt.After(latest) {
			latest = m.startAt
		}
	}
	mu.Unlock()
	if sbMock.startAt.Before(earliest) {
		earliest = sbMock.startAt
	}
	if sbMock.startAt.After(latest) {
		latest = sbMock.startAt
	}
	spread := latest.Sub(earliest)

	cancel()
	<-done

	if spread > 200*time.Millisecond {
		t.Errorf("starts were not parallel: spread = %v (want <200ms)", spread)
	}
}

// TestOrchestrator_MixedProfile_FreezeDoesNotKillSingBox confirms a client
// signalling degradation (channel close) does not bring down sing-box — only
// that client is rebuilt.
func TestOrchestrator_MixedProfile_FreezeDoesNotKillSingBox(t *testing.T) {
	cfg := testConfig([]string{"ac-corp", "ov-home", "karing"})
	bus := events.NewBus()
	stop := drainBus(bus)
	defer stop()
	cmds := events.NewCommands()

	var mu sync.Mutex
	built := map[string]int{}
	var karingMocks []*mockActivator
	o := New(cfg, bus, cmds, zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		mu.Lock()
		defer mu.Unlock()
		built[name]++
		m := newMockActivator(name, nil, nil)
		if name == "karing" {
			karingMocks = append(karingMocks, m)
		}
		return m, nil
	}
	sbMock := newMockActivator("sing-box", nil, nil)
	o.singBoxFactory = func() activator.Activator { return sbMock }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	// Wait for initial builds.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := built["karing"]
		mu.Unlock()
		if n == 1 && !sbMock.startAt.IsZero() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Trigger karing degradation.
	mu.Lock()
	karingMocks[0].triggerDegrade()
	mu.Unlock()

	// Orchestrator should rebuild karing; sing-box must remain untouched.
	deadline = time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := built["karing"]
		mu.Unlock()
		if n >= 2 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	if sbMock.stopped.Load() {
		t.Error("sing-box Stop called after client degraded — should stay alive")
	}
	mu.Lock()
	if built["karing"] < 2 {
		t.Errorf("expected karing to be rebuilt after degrade, got %d builds", built["karing"])
	}
	mu.Unlock()

	cancel()
	<-done
}

// TestOrchestrator_ShutdownReverseOrder confirms that on ctx cancel, sing-box
// stops first, then clients in reverse profile order.
func TestOrchestrator_ShutdownReverseOrder(t *testing.T) {
	if runtime.GOOS == "" { // never true; placeholder for platform-gating if needed later
		t.Skip()
	}
	cfg := testConfig([]string{"a", "b", "c"})
	bus := events.NewBus()
	stop := drainBus(bus)
	defer stop()
	cmds := events.NewCommands()

	var stopOrd []string
	var stopOrdM sync.Mutex
	o := New(cfg, bus, cmds, zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		return newMockActivator(name, &stopOrd, &stopOrdM), nil
	}
	sbMock := newMockActivator("sing-box", &stopOrd, &stopOrdM)
	o.singBoxFactory = func() activator.Activator { return sbMock }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	// Wait until sing-box started.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if !sbMock.startAt.IsZero() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	cancel()
	<-done

	stopOrdM.Lock()
	got := append([]string{}, stopOrd...)
	stopOrdM.Unlock()

	want := []string{"sing-box", "c", "b", "a"}
	if len(got) != len(want) {
		t.Fatalf("stop order length: got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("stop order[%d]: got %q, want %q (full: %v)", i, got[i], want[i], got)
		}
	}
}

// TestOrchestrator_SwitchProfile_DiffStartsAndStops exercises CmdSwitchProfile:
// the clients in the overlap (present in both profiles) must stay running;
// clients only in the old profile must get Stop; clients only in the new
// profile must get newly built and Started. sing-box is never touched by a
// profile switch.
func TestOrchestrator_SwitchProfile_DiffStartsAndStops(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{Path: "ignored", Config: "ignored"},
		Clients: map[string]config.ClientSpec{
			"a": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10001},
			"b": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10002},
			"c": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10003},
		},
		Profiles: map[string][]string{
			"old": {"a", "b"},
			"new": {"b", "c"},
		},
		DefaultProfile: "old",
		Supervisor: config.Supervisor{
			ShutdownTimeout: time.Second,
			MaxRestarts:     5,
			RestartWindow:   time.Minute,
		},
	}

	bus := events.NewBus()
	// Don't drain Events — we want to observe ProfileSwitched ourselves.
	go func() {
		for range bus.Logs {
		}
	}()
	cmds := events.NewCommands()

	var mu sync.Mutex
	built := map[string]int{}
	mocks := map[string]*mockActivator{}
	o := New(cfg, bus, cmds, zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		mu.Lock()
		defer mu.Unlock()
		built[name]++
		m := newMockActivator(name, nil, nil)
		mocks[name] = m
		return m, nil
	}
	sbMock := newMockActivator("sing-box", nil, nil)
	o.singBoxFactory = func() activator.Activator { return sbMock }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	// Wait until initial profile "old" is up (a, b built, sing-box started).
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		okA, okB := built["a"] == 1, built["b"] == 1
		mu.Unlock()
		if okA && okB && !sbMock.startAt.IsZero() {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}

	// Drain any events seen so far.
	drainCh := make(chan struct{})
	gotProfileSwitched := make(chan string, 1)
	go func() {
		for {
			select {
			case <-drainCh:
				return
			case e := <-bus.Events:
				if e.Kind == events.ProfileSwitched {
					select {
					case gotProfileSwitched <- e.Profile:
					default:
					}
				}
			}
		}
	}()

	// Send switch.
	cmds.In <- events.CmdSwitchProfile{Name: "new"}

	// Wait for ProfileSwitched event with the new name.
	select {
	case name := <-gotProfileSwitched:
		if name != "new" {
			t.Errorf("ProfileSwitched event profile = %q, want %q", name, "new")
		}
	case <-time.After(time.Second):
		t.Fatal("did not observe ProfileSwitched event within timeout")
	}

	// Expectations:
	//  - "a" got Stop (was in old, not in new)
	//  - "b" was NOT rebuilt (present in both)
	//  - "c" got built+started
	//  - sing-box was NOT stopped
	// Give the switch goroutine a beat to finish.
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if got := built["a"]; got != 1 {
		t.Errorf("built[a] = %d, want 1 (should not be rebuilt on removal)", got)
	}
	if got := built["b"]; got != 1 {
		t.Errorf("built[b] = %d, want 1 (kept across switch, no rebuild)", got)
	}
	if got := built["c"]; got != 1 {
		t.Errorf("built[c] = %d, want 1 (newly built on switch)", got)
	}
	aStopped := mocks["a"].stopped.Load()
	bStopped := mocks["b"].stopped.Load()
	cStopped := mocks["c"].stopped.Load()
	mu.Unlock()
	if !aStopped {
		t.Error("client 'a' should have been Stop'd when dropped from profile")
	}
	if bStopped {
		t.Error("client 'b' should NOT be Stop'd — it's in both profiles")
	}
	if cStopped {
		t.Error("client 'c' should not be Stop'd — it was just started")
	}
	if sbMock.stopped.Load() {
		t.Error("sing-box should not be touched by a profile switch")
	}

	close(drainCh)
	cancel()
	<-done
}

// TestOrchestrator_SwitchProfile_SameNameNoop exercises the guard: sending
// CmdSwitchProfile with the currently-active name should be a silent no-op.
func TestOrchestrator_SwitchProfile_SameNameNoop(t *testing.T) {
	cfg := testConfig([]string{"a"})
	bus := events.NewBus()
	stop := drainBus(bus)
	defer stop()
	cmds := events.NewCommands()

	var mu sync.Mutex
	built := map[string]int{}
	o := New(cfg, bus, cmds, zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		mu.Lock()
		defer mu.Unlock()
		built[name]++
		return newMockActivator(name, nil, nil), nil
	}
	sbMock := newMockActivator("sing-box", nil, nil)
	o.singBoxFactory = func() activator.Activator { return sbMock }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	// Wait for initial build.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := built["a"]
		mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Same-name switch: must not rebuild a.
	cmds.In <- events.CmdSwitchProfile{Name: "p"}
	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	if got := built["a"]; got != 1 {
		t.Errorf("built[a] = %d on same-profile switch, want 1", got)
	}
	mu.Unlock()

	cancel()
	<-done
}
