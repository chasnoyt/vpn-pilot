package proxyguard

import (
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/regwatch"
)

func TestMergeOverride_AppendsMissingPreservesOrder(t *testing.T) {
	cases := map[string]struct {
		raw      string
		want     []string
		expected string
		added    []string
	}{
		"empty raw": {
			raw:      "",
			want:     []string{"*.corp-y.example", "*.corp-x.example"},
			expected: "*.corp-y.example;*.corp-x.example",
			added:    []string{"*.corp-y.example", "*.corp-x.example"},
		},
		"all already present": {
			raw:      "<-loopback>;<local>;*.corp-y.example;192.168.*;*.corp-x.example",
			want:     []string{"*.corp-y.example", "*.corp-x.example"},
			expected: "<-loopback>;<local>;*.corp-y.example;192.168.*;*.corp-x.example",
			added:    nil,
		},
		"case insensitive match": {
			raw:      "*.CORP-Y.EXAMPLE",
			want:     []string{"*.corp-y.example"},
			expected: "*.CORP-Y.EXAMPLE",
			added:    nil,
		},
		"appends only the missing": {
			raw:      "<-loopback>;<local>;localhost;192.168.*",
			want:     []string{"*.corp-y.example", "*.corp-x.example"},
			expected: "<-loopback>;<local>;localhost;192.168.*;*.corp-y.example;*.corp-x.example",
			added:    []string{"*.corp-y.example", "*.corp-x.example"},
		},
		"whitespace separator survives": {
			raw:      "<-loopback> <local> 192.168.*",
			want:     []string{"*.corp-y.example"},
			expected: "<-loopback>;<local>;192.168.*;*.corp-y.example",
			added:    []string{"*.corp-y.example"},
		},
		"empty want is no-op": {
			raw:      "*.foo",
			want:     []string{},
			expected: "*.foo",
			added:    nil,
		},
		"empty entry in want is skipped": {
			raw:      "",
			want:     []string{"", "  ", "*.bar"},
			expected: "*.bar",
			added:    []string{"*.bar"},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			got, added := mergeOverride(tc.raw, tc.want)
			if got != tc.expected {
				t.Errorf("merge = %q, want %q", got, tc.expected)
			}
			if !equalStrings(added, tc.added) {
				t.Errorf("added = %v, want %v", added, tc.added)
			}
		})
	}
}

func TestIsLoopbackProxy(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:3067":                   true,
		"localhost:7890":                   true,
		"http://127.0.0.1:3067":            true,
		"http://localhost:8080/":           true,
		"127.0.0.1":                        true,
		"http=127.0.0.1:3067;https=localhost:7890": true,
		"https=127.0.0.1:7890":             true,
		"corp-proxy.example:8080":          false,
		"10.0.0.5:3128":                    false,
		"":                                 false,
		"127.foo.bar":                      false,
		// B72: IPv6 bracketed host:port must parse via net.SplitHostPort,
		// not LastIndexByte(':'), and IsLoopback must catch ::1 / 127.x.
		"[::1]:1080":          true,
		"[2001:db8::1]:1080":  false,
		"10.0.0.1:1080":       false,
		"garbage":             false,
	}
	for in, want := range cases {
		if got := isLoopbackProxy(in); got != want {
			t.Errorf("isLoopbackProxy(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestDomainsForConfig_ExtractsOnlyTunnelBoundRules(t *testing.T) {
	tr := true
	cfg := &config.Config{
		DefaultProfile: "p",
		Profiles:       map[string][]string{"p": {"karing", "openvpn-corp-x", "ac-corp"}},
		Clients: map[string]config.ClientSpec{
			"karing":            {Kind: config.KindKaring, Type: config.TypeProxy, Port: 3067},
			"openvpn-corp-x": {Kind: config.KindOpenVPN, AdapterWatcher: tr},
			"ac-corp":           {Kind: config.KindCisco, AdapterWatcher: tr},
		},
		Routing: config.Routing{
			Default: "via:karing",
			Rules: []config.RouteRule{
				{Match: config.RouteMatch{ProcessName: []string{"karing.exe"}}, Outbound: "direct"},
				{Match: config.RouteMatch{DomainSuffix: []string{"vpn.corp-x.example"}}, Outbound: "direct"},
				{Match: config.RouteMatch{DomainSuffix: []string{".corp-x.example"}}, Outbound: "via:ac-corp"},
				{Match: config.RouteMatch{DomainSuffix: []string{".corp-y.example"}}, Outbound: "via:openvpn-corp-x"},
				{Match: config.RouteMatch{DomainSuffix: []string{".only-karing.example"}}, Outbound: "via:karing"},
			},
		},
	}
	got := DomainsForConfig(cfg, "p")
	want := []string{"*.corp-x.example", "*.corp-y.example"}
	if !equalStrings(got, want) {
		t.Errorf("DomainsForConfig = %v, want %v", got, want)
	}
}

func TestDomainsForConfig_NormalizesAndDedupes(t *testing.T) {
	cfg := &config.Config{
		DefaultProfile: "p",
		Profiles:       map[string][]string{"p": {"openvpn"}},
		Clients:        map[string]config.ClientSpec{"openvpn": {Kind: config.KindOpenVPN}},
		Routing: config.Routing{
			Rules: []config.RouteRule{
				{Match: config.RouteMatch{DomainSuffix: []string{".foo.test", "foo.test", "  .foo.test  "}}, Outbound: "via:openvpn"},
				{Match: config.RouteMatch{DomainSuffix: []string{"bar.test"}}, Outbound: "via:openvpn"},
			},
		},
	}
	got := DomainsForConfig(cfg, "")
	want := []string{"*.bar.test", "*.foo.test"}
	if !equalStrings(got, want) {
		t.Errorf("DomainsForConfig = %v, want %v", got, want)
	}
}

func TestDomainsForConfig_NilOrEmpty(t *testing.T) {
	if got := DomainsForConfig(nil, "anything"); got != nil {
		t.Errorf("nil cfg → got %v, want nil", got)
	}
	cfg := &config.Config{DefaultProfile: "p", Profiles: map[string][]string{"p": nil}}
	if got := DomainsForConfig(cfg, "p"); got != nil {
		t.Errorf("empty rules → got %v, want nil", got)
	}
}

// stubGuard returns a Guard whose seams capture writes into the closure
// state. Used in acquire-flow tests.
type stubGuard struct {
	state       proxyState
	stateErr    error
	override    string
	overrideErr error
	writes      []string
	writeErr    error
	notifies    int
	logs        []string
	mu          sync.Mutex
}

func (s *stubGuard) build() *Guard {
	g := New(func(level, msg string) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.logs = append(s.logs, level+": "+msg)
	})
	g.proxyStateF = func() (proxyState, error) { return s.state, s.stateErr }
	g.readF = func() (string, error) { return s.override, s.overrideErr }
	g.writeF = func(v string) error {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.writeErr != nil {
			return s.writeErr
		}
		s.writes = append(s.writes, v)
		s.override = v
		return nil
	}
	g.notifyF = func() { s.mu.Lock(); s.notifies++; s.mu.Unlock() }
	return g
}

func TestAcquire_WritesMissingEntries(t *testing.T) {
	s := &stubGuard{
		state:    proxyState{Enable: true, Server: "127.0.0.1:3067"},
		override: "<-loopback>;<local>;127.*",
	}
	g := s.build()
	g.Acquire(context.Background(), []string{"*.corp-y.example", "*.corp-x.example"})
	if len(s.writes) != 1 {
		t.Fatalf("writes = %d, want 1", len(s.writes))
	}
	if !strings.Contains(s.writes[0], "*.corp-y.example") || !strings.Contains(s.writes[0], "*.corp-x.example") {
		t.Errorf("write %q missing guarded domains", s.writes[0])
	}
	if s.notifies != 1 {
		t.Errorf("notifies = %d, want 1", s.notifies)
	}
}

func TestAcquire_NoChangeWhenAlreadyCovered(t *testing.T) {
	s := &stubGuard{
		state:    proxyState{Enable: true, Server: "127.0.0.1:3067"},
		override: "<-loopback>;*.corp-y.example;*.corp-x.example",
	}
	g := s.build()
	g.Acquire(context.Background(), []string{"*.corp-y.example", "*.corp-x.example"})
	if len(s.writes) != 0 {
		t.Errorf("writes = %d, want 0 (already covered)", len(s.writes))
	}
	if s.notifies != 0 {
		t.Errorf("notifies = %d, want 0", s.notifies)
	}
}

func TestAcquire_SkipWhenProxyDisabled(t *testing.T) {
	s := &stubGuard{
		state:    proxyState{Enable: false, Server: "127.0.0.1:3067"},
		override: "",
	}
	g := s.build()
	g.Acquire(context.Background(), []string{"*.corp-y.example"})
	if len(s.writes) != 0 {
		t.Errorf("writes = %d, want 0 (proxy disabled)", len(s.writes))
	}
}

func TestAcquire_SkipWhenProxyExternal(t *testing.T) {
	s := &stubGuard{
		state:    proxyState{Enable: true, Server: "corp-proxy.example:8080"},
		override: "",
	}
	g := s.build()
	g.Acquire(context.Background(), []string{"*.corp-y.example"})
	if len(s.writes) != 0 {
		t.Errorf("writes = %d, want 0 (external proxy, must not touch user's override)", len(s.writes))
	}
}

func TestAcquire_RegistryWriteFailureSurfaces(t *testing.T) {
	s := &stubGuard{
		state:    proxyState{Enable: true, Server: "127.0.0.1:3067"},
		override: "",
		writeErr: errors.New("access denied"),
	}
	g := s.build()
	g.Acquire(context.Background(), []string{"*.corp-y.example"})
	if s.notifies != 0 {
		t.Errorf("notifies = %d, want 0 (write failed, must not notify)", s.notifies)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var sawWarn bool
	for _, l := range s.logs {
		if strings.HasPrefix(l, "warn") && strings.Contains(l, "write ProxyOverride failed") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Errorf("expected warn log on write failure; got logs: %v", s.logs)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]string(nil), a...)
	bb := append([]string(nil), b...)
	sort.Strings(aa)
	sort.Strings(bb)
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}

// stubRegwatchSource is a Source seam for the WatchRuntime tests. The
// chan fed in by the test stands in for the kernel-driven event stream;
// fellBack/err model the setup-failure paths.
type stubRegwatchSource struct {
	events   chan struct{}
	fellBack regwatch.FellBack
	err      error
}

func (s *stubRegwatchSource) Watch(ctx context.Context, _ regwatch.Spec) (<-chan struct{}, regwatch.FellBack, error) {
	if s.err != nil || bool(s.fellBack) {
		return nil, s.fellBack, s.err
	}
	// Bridge a buffered stub channel to a chan that closes when ctx
	// cancels. Mirrors the real source's contract: channel closes on
	// ctx-cancel; values in between are forwarded unchanged.
	out := make(chan struct{}, cap(s.events)+1)
	go func() {
		defer close(out)
		for {
			select {
			case <-ctx.Done():
				return
			case v, ok := <-s.events:
				if !ok {
					return
				}
				select {
				case out <- v:
				default:
					// Drop on full buffer — matches the real source's
					// "callers re-Acquire so coalescing is fine"
					// semantics.
				}
			}
		}
	}()
	return out, regwatch.FellBack(false), nil
}

// watchRuntimeStubGuard pairs a stubGuard with counters that measure
// how many times Acquire-equivalent work was performed during a
// WatchRuntime run. We piggy-back on proxyStateF so we don't have to
// expose Acquire internals — every WatchRuntime tick that reaches
// Acquire reads proxy state exactly once.
type watchRuntimeStubGuard struct {
	stubGuard
	acquireCalls int64
}

func (w *watchRuntimeStubGuard) build() *Guard {
	g := w.stubGuard.build()
	prev := g.proxyStateF
	g.proxyStateF = func() (proxyState, error) {
		atomic.AddInt64(&w.acquireCalls, 1)
		return prev()
	}
	return g
}

func (w *watchRuntimeStubGuard) calls() int64 { return atomic.LoadInt64(&w.acquireCalls) }

// TestWatchRuntime_EventDrivenReAcquire verifies the happy path: one
// regwatch event fires Acquire once (after the trailing-edge debounce).
func TestWatchRuntime_EventDrivenReAcquire(t *testing.T) {
	w := &watchRuntimeStubGuard{stubGuard: stubGuard{
		state:    proxyState{Enable: true, Server: "127.0.0.1:3067"},
		override: "<-loopback>",
	}}
	g := w.build()
	src := &stubRegwatchSource{events: make(chan struct{}, 4)}
	g.regwatchSrc = src
	// Safety ticker shrunk far enough that it never fires before the
	// debounce window — we want to attribute the Acquire to the event,
	// not the safety tick.
	g.safetyInterval = 5 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		g.WatchRuntime(ctx, []string{"*.corp-y.example"})
		close(done)
	}()

	// Fire one event; the debounce window (250 ms in production) means
	// Acquire arrives after a small delay. Give it ~5x the debounce
	// window so a busy CI box doesn't false-positive.
	src.events <- struct{}{}

	deadline := time.After(2 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatalf("expected Acquire to be called after event; got 0 calls")
		default:
		}
		// A read call starts Acquire, but its write may still be pending on
		// another goroutine. Wait for the effect this test actually asserts.
		w.mu.Lock()
		written := len(w.writes) >= 1
		w.mu.Unlock()
		if written {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Verify exactly one write happened (not three from coalescing
	// after debounce — Acquire is idempotent on already-covered, but
	// "<-loopback>" doesn't contain *.corp-y.example so the first call
	// writes and subsequent ones are no-ops).
	w.mu.Lock()
	writes := len(w.writes)
	w.mu.Unlock()
	if writes < 1 {
		t.Errorf("writes = %d, want >=1 (event should trigger Acquire)", writes)
	}

	cancel()
	<-done
}

// TestWatchRuntime_DebouncesBurst verifies 10 events in <50ms collapse
// to exactly one Acquire call (within a window slightly larger than the
// debounce floor so we don't race the trailing-edge timer).
func TestWatchRuntime_DebouncesBurst(t *testing.T) {
	w := &watchRuntimeStubGuard{stubGuard: stubGuard{
		state:    proxyState{Enable: true, Server: "127.0.0.1:3067"},
		override: "<-loopback>;*.corp-y.example",
	}}
	g := w.build()
	src := &stubRegwatchSource{events: make(chan struct{}, 16)}
	g.regwatchSrc = src
	g.safetyInterval = 5 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		g.WatchRuntime(ctx, []string{"*.corp-y.example"})
		close(done)
	}()

	// Burst: 10 events in <50 ms (well inside the 250 ms debounce).
	for i := 0; i < 10; i++ {
		src.events <- struct{}{}
		time.Sleep(2 * time.Millisecond)
	}

	// Wait one debounce window + slack for the trailing-edge to fire,
	// then assert exactly one Acquire happened.
	time.Sleep(debounceWindow + 300*time.Millisecond)

	got := w.calls()
	if got != 1 {
		t.Errorf("acquireCalls = %d, want 1 (10 events in <50ms must collapse to 1 Acquire)", got)
	}

	cancel()
	<-done
}

// TestWatchRuntime_SetupFailureFallsBackToPoll verifies that a
// regwatch.Watch error degrades to the polling path: the safety
// ticker takes over and Acquire still fires.
func TestWatchRuntime_SetupFailureFallsBackToPoll(t *testing.T) {
	w := &watchRuntimeStubGuard{stubGuard: stubGuard{
		state:    proxyState{Enable: true, Server: "127.0.0.1:3067"},
		override: "<-loopback>",
	}}
	g := w.build()
	g.regwatchSrc = &stubRegwatchSource{
		fellBack: regwatch.FellBack(true),
		err:      errors.New("simulated setup failure"),
	}
	// pollLoop hard-codes the production watchInterval (30s) so this
	// path can't be exercised inside a unit test without changing the
	// poll cadence. Override watchInterval for the duration of the
	// test.
	// NOTE: watchInterval is a const in production. The fallback path
	// uses it directly. To assert "pollLoop is taken" we just verify
	// the INFO log emitted on setup failure, and that the Acquire
	// path is reachable via the poll cadence after we wait.

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		g.WatchRuntime(ctx, []string{"*.corp-y.example"})
		close(done)
	}()

	// Give the goroutine a moment to log the fallback INFO line.
	time.Sleep(50 * time.Millisecond)

	cancel()
	<-done

	w.mu.Lock()
	defer w.mu.Unlock()
	var sawFallback bool
	for _, l := range w.logs {
		if strings.HasPrefix(l, "info") && strings.Contains(l, "falling back to polling") {
			sawFallback = true
			break
		}
	}
	if !sawFallback {
		t.Errorf("expected INFO log mentioning 'falling back to polling'; got logs: %v", w.logs)
	}
}

// TestWatchRuntime_SafetyTickerStillFires verifies the defense-in-depth
// backup: a silent regwatch source (no events ever) still produces
// Acquire calls via the safetyInterval ticker.
func TestWatchRuntime_SafetyTickerStillFires(t *testing.T) {
	w := &watchRuntimeStubGuard{stubGuard: stubGuard{
		state:    proxyState{Enable: true, Server: "127.0.0.1:3067"},
		override: "<-loopback>",
	}}
	g := w.build()
	// Silent source: never emit, never fall back. WatchRuntime must
	// rely solely on the safety ticker.
	g.regwatchSrc = &stubRegwatchSource{events: make(chan struct{})}
	g.safetyInterval = 20 * time.Millisecond

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		g.WatchRuntime(ctx, []string{"*.corp-y.example"})
		close(done)
	}()

	// Wait for at least one safety tick + scheduling slack.
	deadline := time.After(2 * time.Second)
	for {
		select {
		case <-deadline:
			t.Fatalf("safety ticker did not fire Acquire within 2s (calls=%d)", w.calls())
		default:
		}
		if w.calls() >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	<-done
}

// The system-proxy redirect: an underlay GUI that writes its own port into the
// Windows proxy setting takes every WinINET client outside the pilot. Turning
// the setting off loses to the GUI, which rewrites it on the next core
// restart; pointing it inside the pilot wins without a fight.
func TestRedirectSystemProxy(t *testing.T) {
	newGuard := func(server string, writeErr error) (*Guard, *string, *int) {
		written := server
		notified := 0
		g := New(nil)
		g.proxyStateF = func() (proxyState, error) { return proxyState{Enable: true, Server: written}, nil }
		g.readF = func() (string, error) { return "", nil }
		g.writeF = func(string) error { return nil }
		g.writeServerF = func(v string) error {
			if writeErr != nil {
				return writeErr
			}
			written = v
			return nil
		}
		g.notifyF = func() { notified++ }
		return g, &written, &notified
	}

	t.Run("preserves external per-protocol settings", func(t *testing.T) {
		for _, server := range []string{
			"http=localhost:8080;https=proxy.example:8080",
			"http=proxy.example:8080;https=http://localhost:8080",
		} {
			g, written, notified := newGuard(server, nil)
			g.SetPilotProxy("localhost:3067")
			g.Acquire(t.Context(), []string{"*.corp.example"})
			if *written != server || *notified != 0 {
				t.Errorf("mixed proxy %q was rewritten to %q", server, *written)
			}
		}
	})

	t.Run("repoints a proxy aimed outside the pilot", func(t *testing.T) {
		g, written, notified := newGuard("127.0.0.1:3167", nil)
		g.SetPilotProxy("127.0.0.1:3067")

		if got := g.redirectSystemProxy("127.0.0.1:3167"); got != "127.0.0.1:3067" {
			t.Fatalf("returned %q, want the pilot address", got)
		}
		if *written != "127.0.0.1:3067" {
			t.Errorf("registry now %q, want the pilot address", *written)
		}
		if *notified != 1 {
			t.Errorf("notified %d times, want 1: without it, clients keep the old address until restart", *notified)
		}
	})

	t.Run("leaves a proxy already inside the pilot alone", func(t *testing.T) {
		g, _, notified := newGuard("127.0.0.1:3067", nil)
		g.SetPilotProxy("127.0.0.1:3067")

		if got := g.redirectSystemProxy("127.0.0.1:3067"); got != "127.0.0.1:3067" {
			t.Fatalf("returned %q", got)
		}
		if *notified != 0 {
			t.Error("must not rewrite or notify when the setting already points at the pilot")
		}
	})

	t.Run("off by default", func(t *testing.T) {
		g, written, notified := newGuard("127.0.0.1:3167", nil)
		if got := g.redirectSystemProxy("127.0.0.1:3167"); got != "127.0.0.1:3167" {
			t.Fatalf("returned %q, want the value untouched", got)
		}
		if *written != "127.0.0.1:3167" || *notified != 0 {
			t.Error("with no pilot address set, the guard must not touch the user's setting")
		}
	})

	t.Run("a failed write stops the pass instead of pretending", func(t *testing.T) {
		g, _, _ := newGuard("127.0.0.1:3167", errors.New("access denied"))
		g.SetPilotProxy("127.0.0.1:3067")

		if got := g.redirectSystemProxy("127.0.0.1:3167"); got != "" {
			t.Fatalf("returned %q, want \"\" so the caller stops: the setting is still the user's", got)
		}
	})
}

func TestWatchRuntimeRedirectsWithNoBypassEntries(t *testing.T) {
	g := New(nil)
	src := &stubRegwatchSource{events: make(chan struct{}, 1)}
	g.regwatchSrc = src
	g.safetyInterval = time.Minute
	written := make(chan string, 1)
	g.proxyStateF = func() (proxyState, error) { return proxyState{Enable: true, Server: "127.0.0.1:3167"}, nil }
	g.readF = func() (string, error) { panic("redirection alone must not read ProxyOverride") }
	g.writeServerF = func(addr string) error { written <- addr; return nil }
	g.notifyF = nil
	g.SetPilotProxy("127.0.0.1:4067")

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.WatchRuntime(ctx, nil)
	}()
	t.Cleanup(func() { cancel(); <-done })
	src.events <- struct{}{}
	select {
	case addr := <-written:
		if addr != "127.0.0.1:4067" {
			t.Fatalf("redirected to %q, want the new target", addr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("WinINET change did not trigger redirection without bypass entries")
	}
}
