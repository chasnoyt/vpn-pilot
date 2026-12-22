package main

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/leakwatch"
)

type proxyGuardRecorder struct {
	address  string
	acquired []string
}

func (r *proxyGuardRecorder) SetPilotProxy(address string) { r.address = address }
func (r *proxyGuardRecorder) Acquire(context.Context, []string) {
	r.acquired = append(r.acquired, r.address)
}
func (*proxyGuardRecorder) WatchRuntime(ctx context.Context, _ []string) { <-ctx.Done() }

func TestLoopbackGuardBindingsFollowAppliedProfileAndReload(t *testing.T) {
	on, off := true, false
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"first":  {Type: config.TypeProxy, Port: 3167},
			"second": {Type: config.TypeProxy, Port: 3167},
		},
		Profiles:  map[string][]string{"home": {"first"}, "travel": {"second"}},
		SingBox:   config.SingBox{Overrides: config.Overrides{ExtraInbounds: []map[string]any{{"listen_port": 3067, "type": "mixed"}}}},
		LeakWatch: config.LeakWatch{RedirectSystemProxy: &on},
	}
	r := &proxyGuardRecorder{}
	proxy := proxyGuardBinding(r, func(string, string) {})
	leaks := leakWatchBinding(leakwatch.New(cfg, nil, nil))
	// Only the watcher itself is exercised against fake OS tables in leakwatch.
	leaks.watch = nil
	binder := newGuardBinder(nil, proxy, leaks)
	ctx := context.Background()
	binder.prime(ctx, cfg, "home")
	t.Cleanup(proxy.stop)
	if got := leaks.cur[0].Doors[0].Client; got != "first" {
		t.Fatalf("startup door client = %q, want first", got)
	}

	binder.apply(ctx, activeConfig{cfg, "travel"})
	if got := leaks.cur[0].Doors[0].Client; got != "second" {
		t.Fatalf("door client after profile switch = %q, want second", got)
	}
	if len(r.acquired) != 1 {
		t.Fatalf("profile switch reapplied unchanged system proxy: %v", r.acquired)
	}

	reload := cfg.Clone()
	reload.SingBox.Overrides.ExtraInbounds[0]["listen_port"] = 4067
	spec := reload.Clients["second"]
	spec.Port = 4167
	reload.Clients["second"] = spec
	binder.apply(ctx, activeConfig{reload, "travel"})
	if got := leaks.cur[0]; got.Seats[0].Port != 4067 || got.Doors[1].Port != 4167 || got.Doors[1].Client != "second" {
		t.Fatalf("leakwatch did not adopt the reload: %+v", got)
	}
	if want := []string{"127.0.0.1:3067", "127.0.0.1:4067"}; !slices.Equal(r.acquired, want) {
		t.Fatalf("proxy acquisitions = %v, want %v", r.acquired, want)
	}

	missing := reload.Clone()
	missing.SingBox.Overrides.ExtraInbounds = nil
	binder.apply(ctx, activeConfig{missing, "travel"})
	if r.address != "" || len(leaks.cur[0].Seats) != 0 {
		t.Fatalf("removed inbound is still in use: address=%q, seats=%v", r.address, leaks.cur[0].Seats)
	}
	binder.apply(ctx, activeConfig{reload, "travel"})
	disabled := reload.Clone()
	disabled.LeakWatch.RedirectSystemProxy = &off
	binder.apply(ctx, activeConfig{disabled, "travel"})
	if r.address != "" || proxy.running {
		t.Fatal("disabling redirection with no bypass entries left the proxy watcher active")
	}
	binder.apply(ctx, activeConfig{&config.Config{}, ""})
	if len(leaks.cur) != 0 {
		t.Fatalf("removed loopback ports are still being watched: %+v", leaks.cur)
	}
}

// fakeGuard records what the binder asked of one guard.
type fakeGuard struct {
	mu       sync.Mutex
	acquires []string // "next<-prev"
	watching []string // sets a watch loop was started on
	stopped  int      // watch loops that ended
}

func (f *fakeGuard) binding() *binding[string] {
	return &binding[string]{
		name: "fake",
		// The set is the active profile's member list, as wintunguard derives it.
		derive: func(cfg *config.Config, profile string) []string {
			return append([]string(nil), cfg.Profiles[profile]...)
		},
		acquire: func(_ context.Context, next, prev []string) {
			f.mu.Lock()
			defer f.mu.Unlock()
			p := "nil"
			if prev != nil {
				p = strings.Join(prev, ",")
			}
			f.acquires = append(f.acquires, strings.Join(next, ",")+"<-"+p)
		},
		watch: func(ctx context.Context, set []string) {
			f.mu.Lock()
			f.watching = append(f.watching, strings.Join(set, ","))
			f.mu.Unlock()
			<-ctx.Done()
			f.mu.Lock()
			f.stopped++
			f.mu.Unlock()
		},
	}
}

func (f *fakeGuard) snapshot() ([]string, []string, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.acquires...), append([]string(nil), f.watching...), f.stopped
}

func (f *fakeGuard) waitWatching(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, w, _ := f.snapshot(); len(w) >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, w, _ := f.snapshot()
	t.Fatalf("want %d watch loop start(s), got %v", n, w)
}

func profilesCfg() *config.Config {
	return &config.Config{Profiles: map[string][]string{
		"home":   {"karing"},
		"travel": {"karing", "openvpn"},
		"same":   {"karing"},
	}}
}

// B147: a profile switch reaches the guard — the new set is acquired against
// the old one and the watch loop restarts on it; a switch that leaves the
// set unchanged touches nothing.
func TestGuardBinderFollowsTheActiveProfile(t *testing.T) {
	f := &fakeGuard{}
	gb := newGuardBinder(nil, f.binding())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := profilesCfg()
	gb.prime(ctx, cfg, "home")
	gb.start(ctx)
	f.waitWatching(t, 1)
	done := make(chan struct{})
	go func() { gb.run(ctx); close(done) }()

	gb.notify(cfg, "travel")
	f.waitWatching(t, 2)
	acq, watching, stopped := f.snapshot()
	if strings.Join(acq, " | ") != "karing<-nil | karing,openvpn<-karing" {
		t.Fatalf("acquires = %v", acq)
	}
	if watching[1] != "karing,openvpn" || stopped != 1 {
		t.Fatalf("watch restarted on %v with %d stopped loop(s); want the travel set and the home loop stopped", watching, stopped)
	}

	// Re-announcing the profile in effect changes nothing.
	gb.notify(cfg, "travel")
	time.Sleep(50 * time.Millisecond)
	if acq, watching, _ := f.snapshot(); len(acq) != 2 || len(watching) != 2 {
		t.Fatalf("an unchanged set must not re-acquire or restart: acquires=%v watching=%v", acq, watching)
	}

	// Back to home, then to a profile with the same members under another
	// name: the second step is not a change either.
	gb.notify(cfg, "home")
	f.waitWatching(t, 3)
	gb.notify(cfg, "same")
	time.Sleep(50 * time.Millisecond)
	if acq, watching, _ := f.snapshot(); len(acq) != 3 || len(watching) != 3 {
		t.Fatalf("same members under another profile name must not rebind: acquires=%v watching=%v", acq, watching)
	}

	cancel()
	<-done
	if _, _, stopped := f.snapshot(); stopped != 3 {
		t.Fatalf("run must stop every loop before returning (stopped %d, want 3)", stopped)
	}
}

// A config reload that adds a client to the active profile is the other half
// of B147: same profile name, new members.
func TestGuardBinderFollowsAReloadedSnapshot(t *testing.T) {
	f := &fakeGuard{}
	gb := newGuardBinder(nil, f.binding())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfg := profilesCfg()
	gb.prime(ctx, cfg, "home")
	gb.start(ctx)
	go gb.run(ctx)

	next := profilesCfg()
	next.Profiles["home"] = []string{"karing", "hiddify"}
	gb.notify(next, "home")
	f.waitWatching(t, 2)
	if _, watching, _ := f.snapshot(); watching[1] != "karing,hiddify" {
		t.Fatalf("watch set after reload = %q, want karing,hiddify", watching[1])
	}
}

// notify runs on the orchestrator goroutine: it must never block, and only
// the latest configuration matters.
func TestGuardBinderNotifyIsLatestWinsAndNonBlocking(t *testing.T) {
	gb := newGuardBinder(nil)
	cfg := profilesCfg()
	done := make(chan struct{})
	go func() {
		for _, p := range []string{"home", "travel", "same"} {
			gb.notify(cfg, p)
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("notify blocked with nobody reading")
	}
	if st := <-gb.updates; st.profile != "same" {
		t.Fatalf("pending update = %q, want the latest (same)", st.profile)
	}
}

func TestSetKeyIgnoresOrder(t *testing.T) {
	if setKey([]string{"a", "b"}) != setKey([]string{"b", "a"}) {
		t.Fatal("derivers range over maps; the same set in another order is not a change")
	}
	if setKey([]string{"a"}) == setKey([]string{"a", "b"}) {
		t.Fatal("different sets must have different keys")
	}
}
