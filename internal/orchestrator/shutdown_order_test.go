package orchestrator

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// TestShutdown_DrivenTunnelsStopBeforeSingBox pins B264: a tunnel session the
// pilot drives (run_by=cli / master) ends while sing-box still routes its
// underlay to the policy exit; everything else keeps the old order — sing-box
// first, then the rest in reverse startup order.
func TestShutdown_DrivenTunnelsStopBeforeSingBox(t *testing.T) {
	restoreCleanupSeams(t)
	netAdapterQueryFn = func(context.Context, string) ([]cleanupAdapter, error) { return nil, nil }

	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"proxy-user":    {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10001},
			"tunnel-cli":    {RunBy: config.RunByCLI, Type: config.TypeTunnel, Adapter: "Example 1"},
			"tunnel-user":   {RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "Example 2"},
			"tunnel-master": {RunBy: config.RunByMaster, Type: config.TypeTunnel, Adapter: "Example 3"},
			"proxy-master":  {RunBy: config.RunByMaster, Type: config.TypeProxy, Port: 10002},
		},
		Supervisor: config.Supervisor{ShutdownTimeout: time.Second},
	}
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())

	var order []string
	var mu sync.Mutex
	startup := []string{"proxy-user", "tunnel-cli", "tunnel-user", "tunnel-master", "proxy-master"}
	clients := make([]clientEntry, 0, len(startup))
	for _, name := range startup {
		clients = append(clients, clientEntry{name: name, a: newMockActivator(name, &order, &mu)})
	}

	o.shutdown(clients, newMockActivator("sing-box", &order, &mu))

	want := []string{"tunnel-master", "tunnel-cli", "sing-box", "proxy-master", "tunnel-user", "proxy-user"}
	mu.Lock()
	defer mu.Unlock()
	if len(order) != len(want) {
		t.Fatalf("stop order = %v, want %v", order, want)
	}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("stop order = %v, want %v", order, want)
		}
	}
}

// lifecycleActivator stops like the real ones do: when the context its Start
// got is cancelled OR on Stop, whichever comes first, and only then runs its
// teardown (a cli tunnel's disconnect takes teardown). Each step is appended to
// the shared log, so a test sees what actually went down when.
type lifecycleActivator struct {
	name     string
	teardown time.Duration
	log      *[]string
	logMu    *sync.Mutex

	stopOnce sync.Once
	stopCh   chan struct{}
	done     chan struct{}
	degCh    chan struct{}
}

func newLifecycleActivator(name string, teardown time.Duration, log *[]string, mu *sync.Mutex) *lifecycleActivator {
	return &lifecycleActivator{name: name, teardown: teardown, log: log, logMu: mu,
		stopCh: make(chan struct{}), done: make(chan struct{}), degCh: make(chan struct{})}
}

func (l *lifecycleActivator) note(s string) {
	l.logMu.Lock()
	*l.log = append(*l.log, s)
	l.logMu.Unlock()
}

func (l *lifecycleActivator) Name() string             { return l.name }
func (l *lifecycleActivator) Observe() activator.State { return activator.StateUp }
func (l *lifecycleActivator) Hint() string             { return "" }
func (l *lifecycleActivator) Restart()                 {}

func (l *lifecycleActivator) Start(ctx context.Context, _ zerolog.Logger, _ *events.Bus) (<-chan struct{}, error) {
	go func() {
		defer close(l.done)
		defer close(l.degCh)
		select {
		case <-ctx.Done():
		case <-l.stopCh:
		}
		l.note(l.name + " stopping")
		time.Sleep(l.teardown)
		l.note(l.name + " down")
	}()
	return l.degCh, nil
}

func (l *lifecycleActivator) Stop(ctx context.Context) error {
	l.stopOnce.Do(func() { close(l.stopCh) })
	select {
	case <-l.done:
	case <-ctx.Done():
	}
	return nil
}

// TestRun_CancelledRunKeepsSingBoxUntilDrivenTunnelsAreDown pins B264 on the
// path a signal takes: the run context is cancelled for every activator at
// once. Before the fix sing-box got CTRL_BREAK in the same second both cli
// tunnels of the profile began their disconnect, because shutdown() only ordered
// the waits. sing-box must start stopping after the driven tunnel is down.
func TestRun_CancelledRunKeepsSingBoxUntilDrivenTunnelsAreDown(t *testing.T) {
	restoreCleanupSeams(t)
	netAdapterQueryFn = func(context.Context, string) ([]cleanupAdapter, error) { return nil, nil }

	cfg := testConfig([]string{"tunnel-cli"})
	cfg.Clients["tunnel-cli"] = config.ClientSpec{RunBy: config.RunByCLI, Type: config.TypeTunnel, Adapter: "Example 1"}
	bus := events.NewBus()
	stopDrain := drainBus(bus)
	defer stopDrain()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())

	var log []string
	var mu sync.Mutex
	started := make(chan struct{})
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		return newLifecycleActivator(name, 150*time.Millisecond, &log, &mu), nil
	}
	o.singBoxFactory = func() activator.Activator {
		defer close(started)
		return newLifecycleActivator("sing-box", 0, &log, &mu)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("sing-box was never built")
	}
	time.Sleep(50 * time.Millisecond) // let Start return
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}

	mu.Lock()
	defer mu.Unlock()
	idx := func(s string) int {
		for i, v := range log {
			if v == s {
				return i
			}
		}
		return -1
	}
	tunnelDown, sbStopping := idx("tunnel-cli down"), idx("sing-box stopping")
	if tunnelDown < 0 || sbStopping < 0 || sbStopping < tunnelDown {
		t.Fatalf("sing-box began stopping before the driven tunnel was down: %v", log)
	}
}

// A client the snapshot no longer knows (removed by a reload while its
// activator was still live) keeps the old order: it is stopped after sing-box.
func TestShutdownBeforeSingBox_UnknownClientStaysLate(t *testing.T) {
	cfg := &config.Config{Clients: map[string]config.ClientSpec{
		"tunnel-cli": {RunBy: config.RunByCLI, Type: config.TypeTunnel, Adapter: "Example 1"},
	}}
	got := shutdownBeforeSingBox(cfg, []clientEntry{{name: "gone"}, {name: "tunnel-cli"}})
	if got[0] || !got[1] {
		t.Fatalf("early = %v, want [false true]", got)
	}
	if got := shutdownBeforeSingBox(nil, []clientEntry{{name: "tunnel-cli"}}); got[0] {
		t.Fatalf("nil config must keep the old order, got %v", got)
	}
}
