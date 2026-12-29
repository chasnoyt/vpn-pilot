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

// clientMocks records every client activator an orchestrator under test builds.
type clientMocks struct {
	mu  sync.Mutex
	all []*mockActivator
}

func (c *clientMocks) build(name string) *mockActivator {
	m := newMockActivator(name, nil, nil)
	c.mu.Lock()
	c.all = append(c.all, m)
	c.mu.Unlock()
	return m
}

func (c *clientMocks) snapshot() []*mockActivator {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*mockActivator(nil), c.all...)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// startDegradedHarness runs an orchestrator whose main loop the test can hold:
// CmdRunDoctor blocks it until the returned release is called.
func startDegradedHarness(t *testing.T, cfg *config.Config) (mocks *clientMocks, cmds *events.Commands, hold func() (release func()), stop func()) {
	t.Helper()
	bus := events.NewBus()
	stopDrain := drainBus(bus)
	cmds = events.NewCommands()
	mocks = &clientMocks{}
	o := New(cfg, bus, cmds, zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		return mocks.build(name), nil
	}
	o.singBoxFactory = func() activator.Activator { return newMockActivator("sing-box", nil, nil) }
	entered := make(chan struct{})
	gate := make(chan struct{})
	o.doctorRun = func(string) []events.ConfigFinding {
		select {
		case entered <- struct{}{}:
			<-gate
		default: // a doctor pass the test did not ask for (profile switch)
		}
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()

	hold = func() func() {
		held := make(chan struct{})
		go func() { <-entered; close(held) }()
		// The receiver above must be parked before the command runs, or the
		// doctor would take its default branch.
		time.Sleep(20 * time.Millisecond)
		cmds.In <- events.CmdRunDoctor{}
		<-held
		return func() { gate <- struct{}{} }
	}
	return mocks, cmds, hold, func() {
		cancel()
		<-done
		stopDrain()
	}
}

// Switching away from a profile and back runs a NEW activator under the same
// client name while the stopped one's closed degradation channel is still on
// its way to the main loop. The late signal must not be taken for the new
// activator: rebuilding on it would leave two activators driving one client —
// for a run_by=cli VPN, two connect loops against the same gateway.
func TestRun_LateDegradationOfStoppedActivatorIsIgnored(t *testing.T) {
	cfg := testConfig([]string{"vpn"})
	cfg.Clients["karing"] = config.ClientSpec{RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10100}
	cfg.Profiles["p2"] = []string{"karing"}

	// The main loop picks between the late signal and the next command at
	// random, so one round proves nothing.
	for round := 0; round < 40; round++ {
		mocks, cmds, hold, stop := startDegradedHarness(t, cfg)
		release := hold()
		cmds.In <- events.CmdSwitchProfile{Name: "p2"}
		cmds.In <- events.CmdSwitchProfile{Name: "p"}
		release()

		waitFor(t, "the switch back to profile p", func() bool {
			built := mocks.snapshot()
			return len(built) >= 3 && built[1].stopped.Load()
		})
		time.Sleep(5 * time.Millisecond) // let a late signal reach the main loop
		stop()

		built := mocks.snapshot()
		for i, m := range built {
			if !m.stopped.Load() {
				t.Fatalf("round %d: activator #%d of %q was abandoned running: %d activators were built, want 3 (vpn, karing, vpn)",
					round, i, m.name, len(built))
			}
		}
		if len(built) != 3 {
			t.Fatalf("round %d: %d client activators were built, want 3 (vpn, karing, vpn)", round, len(built))
		}
	}
}

// The main loop can be busy for many seconds (a sing-box restart). Clients that
// degrade meanwhile must all be rebuilt afterwards, however many there are — a
// dropped signal leaves a client that nothing watches until the pilot restarts.
func TestRun_EveryDegradedClientIsRebuiltAfterABusyMainLoop(t *testing.T) {
	cfg := testConfig([]string{"c0"})
	mocks, cmds, hold, stop := startDegradedHarness(t, cfg)
	defer stop()
	waitFor(t, "the first client", func() bool { return len(mocks.snapshot()) == 1 })

	// The reloaded profile is larger than anything the starting config had.
	const n = 8
	members := make([]string, n)
	for i := range members {
		members[i] = fmt.Sprintf("c%d", i)
	}
	cmds.In <- events.CmdReloadProfile{Config: testConfig(members)}
	waitFor(t, "the reloaded profile", func() bool {
		built := mocks.snapshot()
		return len(built) == n && built[n-1].Observe() == activator.StateUp
	})

	release := hold()
	for _, m := range mocks.snapshot() {
		m.triggerDegrade()
	}
	time.Sleep(50 * time.Millisecond) // every signal is in flight before the loop resumes
	release()

	waitFor(t, "all degraded clients to be rebuilt", func() bool {
		rebuilt := map[string]int{}
		for _, m := range mocks.snapshot() {
			rebuilt[m.name]++
		}
		for _, name := range members {
			if rebuilt[name] < 2 {
				return false
			}
		}
		return true
	})
}
