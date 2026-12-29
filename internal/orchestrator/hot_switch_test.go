package orchestrator

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

type fakeSelectorClient struct {
	mu      sync.Mutex
	now     string
	failPut bool
	puts    []string
}

func (f *fakeSelectorClient) SelectorNow(_ context.Context, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now, nil
}

func (f *fakeSelectorClient) SwitchSelector(_ context.Context, _, outbound string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failPut {
		return fmt.Errorf("clash_api unreachable (fake)")
	}
	f.now = outbound
	f.puts = append(f.puts, outbound)
	return nil
}

func (f *fakeSelectorClient) setNow(s string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.now = s
}

func (f *fakeSelectorClient) gotPut(outbound string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range f.puts {
		if p == outbound {
			return true
		}
	}
	return false
}

// hotAutoCfg: hot profile switching over two single-client profiles —
// profile "p" (default) egresses via the tunnel client, "p2" via the proxy
// client.
func hotAutoCfg(t *testing.T, dir string) *config.Config {
	t.Helper()
	cfg := autoCfg(t, map[string]config.ClientSpec{
		"ovpn":   {RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "OpenVPN TAP"},
		"karing": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 3067},
	}, dir)
	cfg.Profiles = map[string][]string{
		"p":  {"ovpn"},
		"p2": {"karing"},
	}
	cfg.SingBox.ProfileSwitch = config.ProfileSwitchHot
	return cfg
}

// runHotOrchestrator wires the common harness: mock client activators,
// build-counting sing-box seam, fake clash selector, event capture.
func runHotOrchestrator(t *testing.T, cfg *config.Config, fake *fakeSelectorClient) (
	cmds *events.Commands, built chan *startSignalActivator, switched chan events.Event, shutdown func()) {
	t.Helper()
	return runHotOrchestratorWith(t, cfg, fake, func(name string) activator.Activator {
		return newMockActivator(name, nil, nil)
	})
}

// runHotOrchestratorWith is runHotOrchestrator with the clash client and the
// client activators chosen by the test.
func runHotOrchestratorWith(t *testing.T, cfg *config.Config, clash clashSelectorClient, newClient func(name string) activator.Activator) (
	cmds *events.Commands, built chan *startSignalActivator, switched chan events.Event, shutdown func()) {
	t.Helper()
	bus := events.NewBus()
	cmds = events.NewCommands()
	built = make(chan *startSignalActivator, 4)
	switched = make(chan events.Event, 4)
	stopEvents := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopEvents:
				return
			case ev := <-bus.Events:
				if ev.Kind == events.ProfileSwitched {
					select {
					case switched <- ev:
					default:
					}
				}
			}
		}
	}()
	go func() {
		for range bus.Logs {
		}
	}()

	o := New(cfg, bus, cmds, zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		return newClient(name), nil
	}
	o.singBoxActivatorFactory = func(_, _ string) activator.Activator {
		a := newStartSignalActivator("sing-box")
		built <- a
		return a
	}
	o.clashFactory = func() clashSelectorClient { return clash }

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	var initial *startSignalActivator
	select {
	case initial = <-built:
	case <-time.After(time.Second):
		t.Fatal("expected initial sing-box activator to be built")
	}
	select {
	case <-initial.started:
	case <-time.After(time.Second):
		t.Fatal("expected initial sing-box activator to start")
	}

	return cmds, built, switched, func() {
		close(stopEvents)
		cancel()
		<-done
	}
}

// Hot switch: flipping to another profile must PUT the new egress on the
// selector and keep the running sing-box (no rebuild).
func TestRun_HotSwitchFlipsSelectorWithoutRestart(t *testing.T) {
	cfg := hotAutoCfg(t, t.TempDir())
	fake := &fakeSelectorClient{now: "ovpn"}
	cmds, built, switched, shutdown := runHotOrchestrator(t, cfg, fake)
	defer shutdown()

	cmds.In <- events.CmdSwitchProfile{Name: "p2"}
	select {
	case ev := <-switched:
		if ev.Profile != "p2" {
			t.Fatalf("ProfileSwitched.Profile = %q, want p2", ev.Profile)
		}
	case <-time.After(time.Second):
		t.Fatal("expected ProfileSwitched event")
	}
	select {
	case <-built:
		t.Fatal("hot switch must not rebuild sing-box")
	default:
	}
	if !fake.gotPut("karing") {
		t.Fatalf("selector puts = %v, want karing", fake.puts)
	}
}

// Hot switch fallback: when the selector flip fails, the switch must fall
// back to the restart path instead of leaving the old egress active.
func TestRun_HotSwitchFallsBackToRestartWhenFlipFails(t *testing.T) {
	cfg := hotAutoCfg(t, t.TempDir())
	fake := &fakeSelectorClient{now: "ovpn", failPut: true}
	cmds, built, switched, shutdown := runHotOrchestrator(t, cfg, fake)
	defer shutdown()

	cmds.In <- events.CmdSwitchProfile{Name: "p2"}
	var restarted *startSignalActivator
	select {
	case restarted = <-built:
	case <-time.After(time.Second):
		t.Fatal("expected sing-box rebuild when the selector flip fails")
	}
	select {
	case <-restarted.started:
	case <-time.After(time.Second):
		t.Fatal("expected rebuilt sing-box activator to start")
	}
	select {
	case <-switched:
	case <-time.After(time.Second):
		t.Fatal("expected ProfileSwitched event on the fallback path too")
	}
}

// Guard: a selector knocked off the active profile's egress (sing-box
// restart reset, external PUT) is re-asserted by the periodic guard.
func TestEgressSelectorGuard_CorrectsDrift(t *testing.T) {
	prev := egressSelectorGuardInterval
	egressSelectorGuardInterval = 25 * time.Millisecond
	defer func() { egressSelectorGuardInterval = prev }()

	cfg := hotAutoCfg(t, t.TempDir())
	fake := &fakeSelectorClient{now: "ovpn"} // matches profile p's desired egress
	_, _, _, shutdown := runHotOrchestrator(t, cfg, fake)
	defer shutdown()

	fake.setNow("direct") // simulate drift
	deadline := time.After(2 * time.Second)
	for !fake.gotPut("ovpn") {
		select {
		case <-deadline:
			t.Fatalf("guard did not re-assert ovpn; puts = %v", fake.puts)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// Restart mode: assertEgressSelector is a no-op that must never consult the
// clash client (nil factory would panic if called through).
func TestAssertEgressSelector_RestartModeNoOp(t *testing.T) {
	cfg := autoCfg(t, map[string]config.ClientSpec{}, t.TempDir())
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	o.clashFactory = func() clashSelectorClient {
		t.Fatal("clash client must not be consulted in restart mode")
		return nil
	}
	if !o.assertEgressSelector(context.Background(), "p") {
		t.Fatal("restart mode assertEgressSelector must report success")
	}
}
