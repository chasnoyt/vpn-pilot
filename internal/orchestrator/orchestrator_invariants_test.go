package orchestrator

import (
	"context"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// stuckActivator starts cleanly (returns a live degraded channel, no error) but
// never reaches Up — it reports a fixed non-Up state, modelling a run_by=user
// (attach) client that stays Down waiting for the user, or a Frozen client.
// Unlike mockActivator its Start does NOT flip the state to Up.
type stuckActivator struct {
	*mockActivator
	fixed activator.State
}

func newStuckActivator(name string, state activator.State) *stuckActivator {
	return &stuckActivator{mockActivator: newMockActivator(name, nil, nil), fixed: state}
}

func (a *stuckActivator) Observe() activator.State { return a.fixed }

func (a *stuckActivator) Start(_ context.Context, _ zerolog.Logger, _ *events.Bus) (<-chan struct{}, error) {
	return a.degCh, nil // deliberately stays at fixed state, never Up
}

// TestOrchestrator_SingBoxStartsWhileClientsNeverReachUp pins two invariants:
// "Activator.Start is non-blocking — parallel-start" and "attach clients never
// block orchestrator progress; sing-box must still come up". Every client stays
// Down/Frozen, yet sing-box's Start must be called.
func TestOrchestrator_SingBoxStartsWhileClientsNeverReachUp(t *testing.T) {
	cfg := testConfig([]string{"attach-down", "attach-frozen"})
	bus := events.NewBus()
	stop := drainBus(bus)
	defer stop()

	states := map[string]activator.State{
		"attach-down":   activator.StateDown,
		"attach-frozen": activator.StateFrozen,
	}
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		return newStuckActivator(name, states[name]), nil
	}
	sbMock := newMockActivator("sing-box", nil, nil)
	o.singBoxFactory = func() activator.Activator { return sbMock }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && sbMock.startAt.IsZero() {
		time.Sleep(5 * time.Millisecond)
	}
	started := !sbMock.startAt.IsZero()

	cancel()
	<-done

	if !started {
		t.Fatal("sing-box must start even when every client stays Down/Frozen (parallel-start; attach never blocks orchestrator progress)")
	}
}

// TestBuildSingBoxForStart_ConfigErrorStateIsSibling pins the STATE half of the
// "ConfigError state and event are siblings" invariant: an sbgen failure makes
// buildSingBoxForStart hand back an activator that Observe()s StateConfigError,
// and a fixed config clears it on the next build. (The EVENT half is covered by
// TestRun_ManagedConfigErrorEmitsEventAndStateAtomically.)
func TestBuildSingBoxForStart_ConfigErrorStateIsSibling(t *testing.T) {
	dir := t.TempDir()
	cfg := autoCfg(t, map[string]config.ClientSpec{
		"ac-corp": {RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "Cisco AnyConnect"},
	}, dir)
	cfg.Profiles["p"] = []string{"ac-corp"}
	cfg.Routing.Default = "via:nope" // sbgen.Build fails

	bus := events.NewBus()
	stop := drainBus(bus)
	defer stop()

	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())
	if sb := o.buildSingBoxForStart("p"); sb.Observe() != activator.StateConfigError {
		t.Fatalf("sbgen error must yield a StateConfigError activator, got %v", sb.Observe())
	}

	// Recovery: fix the config, rebuild → the ConfigError state clears.
	cfg.Routing.Default = ""
	if sb := o.buildSingBoxForStart("p"); sb.Observe() == activator.StateConfigError {
		t.Fatal("fixed config must clear the ConfigError state on the next build")
	}
}
