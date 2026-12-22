package activator

import (
	"context"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/process"
)

// scriptedPortWatcherWithSink replaces the diagnostic port watcher with a
// channel-driven stub. Tests push LinkStates into the returned channel and
// inject probe diagnoses through the returned note function (which reaches the
// activator through the very sink production code passes in).
func scriptedPortWatcherWithSink(t *testing.T, buf int) (chan process.LinkState, func(process.ProbeResult)) {
	t.Helper()
	orig := watchPortDiagFn
	t.Cleanup(func() { watchPortDiagFn = orig })

	states := make(chan process.LinkState, buf)
	var mu sync.Mutex
	var sink process.PortProbeSink

	watchPortDiagFn = func(ctx context.Context, _ int, _ time.Duration, s process.PortProbeSink) <-chan process.LinkState {
		mu.Lock()
		sink = s
		mu.Unlock()
		out := make(chan process.LinkState, buf)
		go func() {
			defer close(out)
			for {
				select {
				case <-ctx.Done():
					return
				case st := <-states:
					select {
					case out <- st:
					case <-ctx.Done():
						return
					}
				}
			}
		}()
		return out
	}

	note := func(r process.ProbeResult) {
		mu.Lock()
		fn := sink
		mu.Unlock()
		if fn != nil {
			fn(r)
		}
	}
	return states, note
}

func scriptedPortWatcher(t *testing.T, buf int) chan process.LinkState {
	t.Helper()
	states, _ := scriptedPortWatcherWithSink(t, buf)
	return states
}

func listenerOnFreePort(t *testing.T) (net.Listener, int) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	_, portStr, _ := net.SplitHostPort(l.Addr().String())
	p, _ := strconv.Atoi(portStr)
	return l, p
}

func freePort(t *testing.T) int {
	t.Helper()
	l, p := listenerOnFreePort(t)
	_ = l.Close()
	return p
}

func TestAttach_FactoryRejectsInvalidSpecs(t *testing.T) {
	cases := []struct {
		desc string
		spec config.ClientSpec
	}{
		{"tunnel without adapter", config.ClientSpec{Type: config.TypeTunnel}},
		{"proxy without port", config.ClientSpec{Type: config.TypeProxy}},
		{"bad type", config.ClientSpec{Type: "bogus"}},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			_, err := newAttachActivator("x", tc.spec, config.Supervisor{})
			if err == nil {
				t.Error("want error, got nil")
			}
		})
	}
}

func TestAttach_ProxyDetectsUp(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()

	l, port := listenerOnFreePort(t)
	defer l.Close()

	a, err := newAttachActivator("v2rayn", config.ClientSpec{
		RunBy:     config.RunByUser,
		Type:      config.TypeProxy,
		Port:      port,
		WaitForUp: 10 * time.Second,
	}, config.Supervisor{})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	_, err = a.Start(ctx, zerolog.Nop(), bus)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	waitFor(t, 15*time.Second, func() bool { return a.Observe() == StateUp }, "StateUp")

	if got := a.Hint(); got != "" {
		t.Errorf("Hint() when Up = %q, want empty", got)
	}
	_ = a.Stop(context.Background())
}

func TestAttach_ProxyDown_StaysAliveWithHint(t *testing.T) {
	bus, stop := busWithDrain(t)
	defer stop()

	port := freePort(t) // nothing listening here

	a, err := newAttachActivator("v2rayn", config.ClientSpec{
		RunBy:     config.RunByUser,
		Type:      config.TypeProxy,
		Port:      port,
		WaitForUp: 500 * time.Millisecond, // fast timeout for test
		Hint:      "Start v2rayN please",
	}, config.Supervisor{})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	deg, err := a.Start(ctx, zerolog.Nop(), bus)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	waitFor(t, 3*time.Second, func() bool { return a.Observe() == StateDown }, "StateDown after wait_for_up")

	// Hint must be the custom one
	if got := a.Hint(); got != "Start v2rayN please" {
		t.Errorf("Hint() = %q, want custom hint", got)
	}

	// Degraded channel must stay OPEN — attach doesn't escalate just because the user hasn't started the client yet.
	select {
	case <-deg:
		t.Error("degraded channel closed while Down (expected to stay open)")
	case <-time.After(200 * time.Millisecond):
	}

	_ = a.Stop(context.Background())
}

func TestAttach_UpThenDownClosesDegraded(t *testing.T) {
	origWindow := attachProxyRecoveryWindow
	attachProxyRecoveryWindow = 100 * time.Millisecond
	t.Cleanup(func() { attachProxyRecoveryWindow = origWindow })

	bus, stop := busWithDrain(t)
	defer stop()

	l, port := listenerOnFreePort(t)

	a, err := newAttachActivator("v2rayn", config.ClientSpec{
		RunBy:     config.RunByUser,
		Type:      config.TypeProxy,
		Port:      port,
		WaitForUp: 10 * time.Second,
	}, config.Supervisor{})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	deg, err := a.Start(ctx, zerolog.Nop(), bus)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	waitFor(t, 15*time.Second, func() bool { return a.Observe() == StateUp }, "StateUp")

	// Kill the listener — within DefaultWatchInterval (5s) the probe should fail.
	_ = l.Close()

	select {
	case <-deg:
	case <-time.After(15 * time.Second):
		t.Fatal("degraded channel not closed after port went down")
	}
	if a.Observe() != StateDegraded {
		t.Errorf("state after Up→Down = %v, want Degraded", a.Observe())
	}

	// Hint should now be the default (spec.Hint was empty) and mention the port.
	h := a.Hint()
	if h == "" || !strings.Contains(h, strconv.Itoa(port)) {
		t.Errorf("Hint() after Degraded = %q, want non-empty mentioning port", h)
	}

	_ = a.Stop(context.Background())
}

func TestAttach_RepeatedDegradeReleasesWatchers(t *testing.T) {
	origWindow := attachProxyRecoveryWindow
	attachProxyRecoveryWindow = 0
	t.Cleanup(func() { attachProxyRecoveryWindow = origWindow })

	origPort, origAdapter := watchPortDiagFn, watchAdapterFn
	t.Cleanup(func() { watchPortDiagFn, watchAdapterFn = origPort, origAdapter })

	bus, stop := busWithDrain(t)
	defer stop()

	for _, tc := range []struct {
		name string
		spec config.ClientSpec
	}{
		{"proxy", config.ClientSpec{Type: config.TypeProxy, Port: 3067}},
		{"adapter", config.ClientSpec{Type: config.TypeTunnel, Adapter: "test-adapter"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			watcherStarted := make(chan context.Context, 1)
			watcherExited := make(chan struct{}, 1)
			watch := func(ctx context.Context) <-chan process.LinkState {
				states := make(chan process.LinkState, 2)
				states <- process.LinkUp
				states <- process.LinkDown
				watcherStarted <- ctx
				go func() {
					<-ctx.Done()
					watcherExited <- struct{}{}
				}()
				return states
			}
			watchPortDiagFn = func(ctx context.Context, _ int, _ time.Duration, _ process.PortProbeSink) <-chan process.LinkState {
				return watch(ctx)
			}
			watchAdapterFn = func(ctx context.Context, _ string, _ time.Duration) <-chan process.LinkState {
				return watch(ctx)
			}

			for i := 0; i < 25; i++ {
				a, err := newAttachActivator(tc.name, tc.spec, config.Supervisor{})
				if err != nil {
					t.Fatalf("cycle %d: factory: %v", i, err)
				}
				degraded, err := a.Start(context.Background(), zerolog.Nop(), bus)
				if err != nil {
					t.Fatalf("cycle %d: Start: %v", i, err)
				}
				t.Cleanup(func() { _ = a.Stop(context.Background()) })
				select {
				case <-degraded:
				case <-time.After(time.Second):
					t.Fatalf("cycle %d: activator did not degrade", i)
				}
				watcherCtx := <-watcherStarted
				if watcherCtx.Err() != context.Canceled {
					t.Fatalf("cycle %d: watcher context still active after degradation", i)
				}
				select {
				case <-watcherExited:
				case <-time.After(time.Second):
					t.Fatalf("cycle %d: watcher did not exit", i)
				}
			}
		})
	}
}

func TestAttach_ProxyShortDownRecoversWithoutDegraded(t *testing.T) {
	origWindow := attachProxyRecoveryWindow
	t.Cleanup(func() { attachProxyRecoveryWindow = origWindow })
	attachProxyRecoveryWindow = 300 * time.Millisecond

	states := scriptedPortWatcher(t, 4)

	bus, stop := busWithDrain(t)
	defer stop()
	a, err := newAttachActivator("karing", config.ClientSpec{
		RunBy:     config.RunByUser,
		Type:      config.TypeProxy,
		Port:      3067,
		WaitForUp: time.Second,
	}, config.Supervisor{})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	deg, err := a.Start(ctx, zerolog.Nop(), bus)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	states <- process.LinkUp
	waitFor(t, time.Second, func() bool { return a.Observe() == StateUp }, "initial StateUp")
	states <- process.LinkDown
	time.Sleep(50 * time.Millisecond)
	states <- process.LinkUp
	waitFor(t, time.Second, func() bool { return a.Observe() == StateUp }, "recovered StateUp")

	select {
	case <-deg:
		t.Fatal("degraded channel closed during short proxy listener restart")
	case <-time.After(attachProxyRecoveryWindow + 100*time.Millisecond):
	}

	_ = a.Stop(context.Background())
}

func TestAttach_ProxySustainedDownClosesDegradedAfterRecoveryWindow(t *testing.T) {
	origWindow := attachProxyRecoveryWindow
	t.Cleanup(func() { attachProxyRecoveryWindow = origWindow })
	attachProxyRecoveryWindow = 100 * time.Millisecond

	states := scriptedPortWatcher(t, 2)

	bus, stop := busWithDrain(t)
	defer stop()
	a, err := newAttachActivator("karing", config.ClientSpec{
		RunBy:     config.RunByUser,
		Type:      config.TypeProxy,
		Port:      3067,
		WaitForUp: time.Second,
	}, config.Supervisor{})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	deg, err := a.Start(ctx, zerolog.Nop(), bus)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	states <- process.LinkUp
	waitFor(t, time.Second, func() bool { return a.Observe() == StateUp }, "initial StateUp")
	states <- process.LinkDown

	select {
	case <-deg:
	case <-time.After(time.Second):
		t.Fatal("degraded channel not closed after sustained proxy listener loss")
	}
	if a.Observe() != StateDegraded {
		t.Fatalf("state = %v, want Degraded", a.Observe())
	}

	_ = a.Stop(context.Background())
}

// A flap that the recovery window absorbed must still be reported to the
// aggregator: the activator is the only place that sees it, and nothing else
// can count the rate.
func TestAttach_AbsorbedFlapIsReportedToSink(t *testing.T) {
	origWindow := attachProxyRecoveryWindow
	t.Cleanup(func() { attachProxyRecoveryWindow = origWindow })
	attachProxyRecoveryWindow = 500 * time.Millisecond

	states, note := scriptedPortWatcherWithSink(t, 4)

	bus, stop := busWithDrain(t)
	defer stop()
	act, err := newAttachActivator("karing", config.ClientSpec{
		RunBy:     config.RunByUser,
		Type:      config.TypeProxy,
		Port:      3067,
		WaitForUp: time.Second,
	}, config.Supervisor{})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	a := act.(*attachActivator)

	type report struct {
		client string
		down   time.Duration
	}
	reports := make(chan report, 4)
	a.SetListenerFlapSink(func(client string, _ time.Time, down time.Duration) {
		reports <- report{client: client, down: down}
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}

	states <- process.LinkUp
	waitFor(t, time.Second, func() bool { return a.Observe() == StateUp }, "initial StateUp")

	note(process.ProbeResult{TimedOut: true, Latency: process.DefaultDialTimeout, Attempts: 2})
	states <- process.LinkDown
	time.Sleep(60 * time.Millisecond)
	note(process.ProbeResult{Up: true, Latency: 4 * time.Millisecond})
	states <- process.LinkUp

	select {
	case r := <-reports:
		if r.client != "karing" {
			t.Errorf("flap client = %q, want karing", r.client)
		}
		if r.down <= 0 {
			t.Errorf("flap down = %v, want a positive gap", r.down)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("absorbed flap was never reported to the sink")
	}

	_ = a.Stop(context.Background())
}

// The two failure modes must not share copy: "gone" tells the user to restart
// the client, "stopped accepting" tells them the socket is up and the core is
// the problem. Conflating them is what the old boolean probe did.
func TestAttach_DropPhraseAndCopyFollowTheProbeDiagnosis(t *testing.T) {
	a := &attachActivator{name: "karing", spec: config.ClientSpec{Type: config.TypeProxy, Port: 3067}}

	if got := a.dropPhrase(); !strings.Contains(got, "stopped answering") {
		t.Errorf("no probe yet: dropPhrase() = %q, want the neutral wording", got)
	}

	a.noteProbe(process.ProbeResult{Refused: true})
	if got := a.dropPhrase(); !strings.Contains(got, "gone") {
		t.Errorf("refused: dropPhrase() = %q, want it to say the listener is gone", got)
	}
	msg, cta := a.proxyDownCopy("Karing")
	if !strings.Contains(cta, "enable") {
		t.Errorf("refused: CTA = %q, want the enable-the-port advice", cta)
	}
	if strings.Contains(msg, "still listens") {
		t.Errorf("refused: INFO = %q, must not claim the socket still listens", msg)
	}

	a.noteProbe(process.ProbeResult{TimedOut: true, Latency: process.DefaultDialTimeout})
	if got := a.dropPhrase(); !strings.Contains(got, "stopped accepting") {
		t.Errorf("stalled: dropPhrase() = %q, want the accept-stall wording", got)
	}
	msg, cta = a.proxyDownCopy("Karing")
	if !strings.Contains(msg, "still listens") {
		t.Errorf("stalled: INFO = %q, want it to state the socket still listens", msg)
	}
	if strings.Contains(cta, "enable") {
		t.Errorf("stalled: CTA = %q, must not tell the user to enable an already-listening port", cta)
	}
	if !strings.Contains(cta, "core health") {
		t.Errorf("stalled: CTA = %q, want it to point at core health", cta)
	}
}

func TestAttach_FactoryRegistered(t *testing.T) {
	if _, ok := Factories[config.RunByUser]; !ok {
		t.Fatal("Factories[\"attach\"] is not registered")
	}
}

// TestAttach_AdapterWatcherOpUp_UsesFlagUp verifies spec.AdapterWatcher=true
// routes attach's watcher through WatchAdapterUp (layer 2) instead of
// WatchAdapter (layer 1). The seam (watchAdapterFn / watchAdapterUpFn) is
// swapped for counters so we don't need a real adapter.
func TestAttach_AdapterWatcherOpUp_UsesFlagUp(t *testing.T) {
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

	spec := config.ClientSpec{Type: config.TypeTunnel, Adapter: "nic", AdapterWatcher: true, WaitForUp: 50 * time.Millisecond}
	a, err := newAttachActivator("t", spec, config.Supervisor{})
	if err != nil {
		t.Fatalf("newAttachActivator: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	bus, stop := busWithDrain(t)
	defer stop()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}
	// Give the goroutine a moment to call the watcher.
	time.Sleep(20 * time.Millisecond)
	cancel()
	_ = a.Stop(context.Background())

	if upCalls != 1 || presentCalls != 0 {
		t.Errorf("adapter_watcher=true: want 1 WatchAdapterUp call, 0 WatchAdapter, got up=%d present=%d",
			upCalls, presentCalls)
	}
}

// A probe discarded because the host froze the watcher must not be attributed to
// the client: it leaves a host-stall line, keeps the client Up, and does not
// poison the drop wording of a later, genuine failure.
func TestAttach_HostStallIsNotBlamedOnTheClient(t *testing.T) {
	origInterval := attachStallLogInterval
	t.Cleanup(func() { attachStallLogInterval = origInterval })
	attachStallLogInterval = time.Millisecond

	states, note := scriptedPortWatcherWithSink(t, 4)

	bus, stop := busWithDrain(t)
	defer stop()
	act, err := newAttachActivator("karing", config.ClientSpec{
		RunBy:     config.RunByUser,
		Type:      config.TypeProxy,
		Port:      3067,
		WaitForUp: time.Second,
	}, config.Supervisor{})
	if err != nil {
		t.Fatalf("factory: %v", err)
	}
	a := act.(*attachActivator)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := a.Start(ctx, zerolog.Nop(), bus); err != nil {
		t.Fatalf("Start: %v", err)
	}

	states <- process.LinkUp
	waitFor(t, time.Second, func() bool { return a.Observe() == StateUp }, "initial StateUp")

	// Last decisive diagnosis: refused. Then a host stall arrives.
	note(process.ProbeResult{Refused: true})
	note(process.ProbeResult{Indeterminate: true, LateBy: 8 * time.Second, TimedOut: true})

	waitFor(t, time.Second, func() bool { return a.stalls.Load() == 1 }, "host stall counted")

	if a.Observe() != StateUp {
		t.Errorf("state = %v after a host stall, want Up (the stall says nothing about the port)", a.Observe())
	}
	if got := a.dropPhrase(); !strings.Contains(got, "gone") {
		t.Errorf("dropPhrase() = %q, want the last DECISIVE diagnosis (refused), not the stall", got)
	}

	_ = a.Stop(context.Background())
}
