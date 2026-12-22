package activator

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
)

type fakeNetGate struct {
	mu      sync.Mutex
	offline bool
	ch      chan struct{}
}

func newFakeNetGate(offline bool) *fakeNetGate {
	return &fakeNetGate{offline: offline, ch: make(chan struct{})}
}

func (g *fakeNetGate) Offline() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.offline
}

func (g *fakeNetGate) Changed() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.ch
}

func (g *fakeNetGate) set(offline bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.offline == offline {
		return
	}
	g.offline = offline
	close(g.ch)
	g.ch = make(chan struct{})
}

func installNetGate(t *testing.T, g NetGate) {
	t.Helper()
	SetNetGate(g)
	t.Cleanup(func() { SetNetGate(nil) })
}

// syncBuffer is a goroutine-safe log sink for asserting activator log lines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) contains(sub string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Contains(s.b.String(), sub)
}

// spawnCountingSpec is a CLI client whose every connect attempt appends one
// line to a file and exits 0, but whose port never comes up: each attempt
// fails after WaitForUp.
func spawnCountingSpec(t *testing.T, wait time.Duration) (config.ClientSpec, string) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "spawns.txt")
	bin, args := helperArgs("append", file, "spawn")
	return config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeProxy,
		Port:        1080,
		CLI:         bin,
		ConnectArgs: args,
		WaitForUp:   wait,
	}, file
}

func TestCLI_OfflineParksWithoutSpawningAndConnectsWhenUplinkReturns(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()
	installCLIWatchers(t, nil)
	gate := newFakeNetGate(true)
	installNetGate(t, gate)

	spec, file := spawnCountingSpec(t, 50*time.Millisecond)
	a, err := newCLIActivator("cli", spec, config.Supervisor{MaxRestarts: 3, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 3*time.Second, func() bool { return a.Observe() == StateDegraded }, "StateDegraded while paused")
	time.Sleep(300 * time.Millisecond)
	if n := len(readHelperLines(t, file)); n != 0 {
		t.Fatalf("spawned %d connect attempts without an uplink", n)
	}

	gate.set(false)
	waitFor(t, 5*time.Second, func() bool { return len(readHelperLines(t, file)) >= 1 }, "a connect attempt after the uplink returned")
	_ = a.Stop(context.Background())
}

func TestCLI_OfflineFailuresDoNotFreeze(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()
	installCLIWatchers(t, nil)
	installNetGate(t, newFakeNetGate(true))
	orig := cliOfflineHeartbeat
	cliOfflineHeartbeat = 30 * time.Millisecond
	t.Cleanup(func() { cliOfflineHeartbeat = orig })

	// MaxRestarts 1: two counted failures would freeze it (TestCLI_ConnectFailureTripsFrozen).
	spec, file := spawnCountingSpec(t, 30*time.Millisecond)
	a, err := newCLIActivator("cli", spec, config.Supervisor{MaxRestarts: 1, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 10*time.Second, func() bool { return len(readHelperLines(t, file)) >= 3 }, "three heartbeat attempts")
	if a.Observe() == StateFrozen {
		t.Fatal("failures without an uplink froze the client")
	}
	_ = a.Stop(context.Background())
}

func TestCLI_UplinkDropDuringBackoffReconnectsOnReturn(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()
	installCLIWatchers(t, nil)
	gate := newFakeNetGate(false)
	installNetGate(t, gate)

	spec, file := spawnCountingSpec(t, 50*time.Millisecond)
	a, err := newCLIActivator("cli", spec, config.Supervisor{MaxRestarts: 20, RestartWindow: time.Minute})
	if err != nil {
		t.Fatalf("newCLIActivator: %v", err)
	}
	// Four earlier failures: the next backoff is the 30 s cap (±20%).
	act := a.(*cliActivator)
	for i := 0; i < 4; i++ {
		act.policy.window.Record(time.Now())
	}
	logs := &syncBuffer{}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.New(logs), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	waitFor(t, 5*time.Second, func() bool { return logs.contains("CLI reconnect in") }, "first failure and its backoff")

	gate.set(true)
	waitFor(t, 3*time.Second, func() bool { return logs.contains("connect attempts paused") }, "parked on the uplink drop")
	start := time.Now()
	gate.set(false)
	waitFor(t, 5*time.Second, func() bool { return len(readHelperLines(t, file)) >= 2 }, "reconnect right after the uplink returned")
	if waited := time.Since(start); waited > 10*time.Second {
		t.Fatalf("second attempt came after %s — waited out the backoff", waited)
	}
	_ = a.Stop(context.Background())
}

// No gate installed: the legacy loop is untouched.
func TestCLI_NoGateKeepsLegacyBehaviour(t *testing.T) {
	SetNetGate(nil)
	if netGateOffline() || netGateChanged() != nil {
		t.Fatal("nil gate must read online with a nil change channel")
	}
}
