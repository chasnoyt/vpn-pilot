package activator

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
)

type fakeRoutingGate struct{ ready atomic.Bool }

func (g *fakeRoutingGate) RoutingReady() bool { return g.ready.Load() }

func installRoutingGate(t *testing.T, g RoutingGate) {
	t.Helper()
	SetRoutingGate(g)
	t.Cleanup(func() { SetRoutingGate(nil) })
}

// No connect attempt while sing-box is not running; the first one follows
// readiness within a poll.
func TestCLI_WaitsForRoutingOwnerBeforeConnecting(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()
	installCLIWatchers(t, nil)
	gate := &fakeRoutingGate{}
	installRoutingGate(t, gate)

	spec, file := spawnCountingSpec(t, 50*time.Millisecond)
	a, err := newCLIActivator("cli", spec, config.Supervisor{MaxRestarts: 20, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.New(logs), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return logs.contains("waiting for sing-box") }, "the wait log line")
	time.Sleep(400 * time.Millisecond)
	if n := len(readHelperLines(t, file)); n != 0 {
		t.Fatalf("spawned %d connect attempts before sing-box ran", n)
	}

	gate.ready.Store(true)
	waitFor(t, 3*time.Second, func() bool { return len(readHelperLines(t, file)) >= 1 }, "a connect attempt once sing-box runs")
	_ = a.Stop(context.Background())
}

// A sing-box that never comes up must not stop the client for good.
func TestCLI_RoutingWaitIsBounded(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()
	installCLIWatchers(t, nil)
	installRoutingGate(t, &fakeRoutingGate{})
	orig := cliRoutingWait
	cliRoutingWait = 200 * time.Millisecond
	t.Cleanup(func() { cliRoutingWait = orig })

	spec, file := spawnCountingSpec(t, 50*time.Millisecond)
	a, err := newCLIActivator("cli", spec, config.Supervisor{MaxRestarts: 20, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return len(readHelperLines(t, file)) >= 1 }, "an attempt after the bounded wait")
	_ = a.Stop(context.Background())
}

func TestCLI_NoRoutingGateNeverWaits(t *testing.T) {
	SetRoutingGate(nil)
	if !routingReady() {
		t.Fatal("without a gate the routing owner must read as ready")
	}
}
