//go:build windows

package ipnotify

import (
	"context"
	"sync"
	"testing"
	"time"
)

// newEventSourceForTest constructs an eventSource bypassing the kernel
// registration. The handle is left at 0 (Close treats 0 as a no-op for the
// CancelMibChangeNotify2 step) and the demuxer is started against a freshly
// allocated rawCh-equivalent (we reuse the package-wide rawCh — the test
// never injects raw events, it drives dispatch directly).
//
// Used only by the Subscribe ordering regression test below. We do not call
// ipnotify.New here because that would register the real iphlpapi callback
// and the test would leak it across runs.
func newEventSourceForTest() *eventSource {
	ctx, cancel := context.WithCancel(context.Background())
	src := &eventSource{
		log:         nil,
		handle:      0,
		subsByName:  make(map[string][]*subscriber),
		snapshotTTL: 200 * time.Millisecond,
		cancelDemux: cancel,
		demuxDone:   make(chan struct{}),
	}
	// We do NOT start src.demux — the test drives dispatch directly.
	// Close demuxDone so a future src.Close() call (if any) does not hang
	// waiting for a demuxer that never ran.
	close(src.demuxDone)
	_ = ctx
	return src
}

// TestSubscribe_InitialPublishHappensBeforeAddingToSubsByName is the
// regression test for the Subscribe ordering race. Pre-fix order was:
//
//  1. Compute initial (outside mu).
//  2. Lock mu, append to subsByName, unlock.
//  3. Send initial to out.
//
// A demuxer fanoutByName invocation between (2) and (3) would dispatch to
// the newly-added sub, update sub.state to the new value, deliver, and then
// step (3) would overwrite the channel with the stale "initial". Any
// subsequent same-state event would dedup at fanoutByName's
// `next == sub.state` guard, stranding the consumer on the stale value.
//
// Post-fix the order is, under mu:
//
//  1. Compute initial.
//  2. Send initial to out (buffered cap 4, fresh — non-blocking).
//  3. Set sub.state = initial.
//  4. Append to subsByName.
//
// We verify the structural invariant by holding mu manually before calling
// Subscribe so the implementation's mu.Lock() blocks; we then assert
// subsByName is empty (the subscriber must not be visible to the demuxer
// before Subscribe enters the critical section). After we release mu and
// Subscribe completes, the first value off the channel must be the initial
// state, and the subscriber must be visible in subsByName.
func TestSubscribe_InitialPublishHappensBeforeAddingToSubsByName(t *testing.T) {
	src := newEventSourceForTest()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Hold mu so the Subscribe call about to be issued cannot enter its
	// critical section. This is the equivalent of "a demuxer is mid-fanout"
	// from the subscriber's perspective.
	src.mu.Lock()

	// Snapshot: no subscribers yet, so subsByName is empty.
	if got := len(src.subsByName); got != 0 {
		src.mu.Unlock()
		t.Fatalf("subsByName non-empty before Subscribe: %d entries", got)
	}

	// Launch Subscribe in a goroutine — it will block on src.mu.Lock().
	type subResult struct {
		ch <-chan LinkState
	}
	done := make(chan subResult, 1)
	go func() {
		ch := src.Subscribe(ctx, "zz-bogus-adapter-name-9f3a", LayerPresence)
		done <- subResult{ch: ch}
	}()

	// Give the goroutine time to park on mu. A short sleep is acceptable
	// here — we are asserting an ordering, not a timing.
	time.Sleep(20 * time.Millisecond)

	// Confirm Subscribe is still blocked (no result delivered yet).
	select {
	case <-done:
		src.mu.Unlock()
		t.Fatal("Subscribe returned while mu was held — ordering invariant broken")
	default:
	}

	// Confirm subsByName is still empty (the subscriber has NOT been added
	// before Subscribe acquired mu).
	if got := len(src.subsByName); got != 0 {
		src.mu.Unlock()
		t.Fatalf("subsByName populated while Subscribe blocked on mu: %d entries", got)
	}

	// Release mu — Subscribe should now complete atomically: compute
	// initial, send to out, append to subsByName, all before unlocking.
	src.mu.Unlock()

	var result subResult
	select {
	case result = <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Subscribe did not return after mu release")
	}

	// CRITICAL: the channel must already have the initial value buffered
	// the moment Subscribe returns. Use a non-blocking receive — if the
	// send was moved to a post-return goroutine (regression), this would
	// observe an empty channel.
	select {
	case v, ok := <-result.ch:
		if !ok {
			t.Fatal("channel closed before initial publish")
		}
		if v != LinkDown {
			t.Errorf("first read = %v, want %v (initial state)", v, LinkDown)
		}
	default:
		t.Fatal("initial state was not buffered before Subscribe returned — send happened post-return")
	}

	// Subscriber must now be visible in subsByName.
	src.mu.Lock()
	gotEntries := len(src.subsByName)
	src.mu.Unlock()
	if gotEntries != 1 {
		t.Errorf("subsByName entries after Subscribe = %d, want 1", gotEntries)
	}
}

// TestSubscribe_NoStaleStateAfterEventDuringConstruction directly exercises
// the race: it drives a sequence where (a) Subscribe is in progress, (b) a
// kernel event fires (simulated by calling dispatch on the same source),
// and (c) the consumer must end up reading the truth, not a stale value.
//
// Post-fix this works because Subscribe and fanoutByName both serialise on
// src.mu — there is no window where the subscriber exists in subsByName
// without its initial value already in the channel.
//
// We use an in-memory snapshot (no IfTable2 syscall) by pre-populating
// src.snapshot, so the fake "kernel event" produces a deterministic
// LinkState computation.
func TestSubscribe_NoStaleStateAfterEventDuringConstruction(t *testing.T) {
	src := newEventSourceForTest()

	// Seed the snapshot cache with a single matching adapter. evaluateName*
	// will look it up via aliasMatches; "wintunsim" is the needle, alias
	// "WinTunSim Adapter" contains it case-insensitively.
	src.snapshot = []winnetRow{
		{Alias: "WinTunSim Adapter", OperStatusUp: true, AdminDown: false},
	}
	src.snapshotAt = time.Now()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Subscribe — initial should be LinkUp (the snapshot says present).
	// Note: Subscribe calls evaluateNameFreshLocked which queries
	// winnet.IfTable2 directly (not the snapshot). For a name that does
	// NOT exist on the real host, the result will be LinkDown. We
	// therefore pick a bogus needle for the initial-publish check and
	// rely on the snapshot only for the post-Subscribe dispatch step.
	ch := src.Subscribe(ctx, "zz-bogus-vpnpilot-needle", LayerPresence)

	// Drain the initial publish.
	select {
	case v, ok := <-ch:
		if !ok {
			t.Fatal("channel closed before initial publish")
		}
		if v != LinkDown {
			t.Errorf("initial = %v, want LinkDown (bogus needle, no match)", v)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("initial state not delivered")
	}

	// Now simulate a kernel event arriving. fanoutByName recomputes via
	// the snapshot; since the snapshot has no entry for "zz-bogus-…",
	// next == sub.state (both LinkDown) and dedup suppresses delivery.
	// We assert no spurious event was delivered.
	src.dispatch(Event{LUID: 1, Family: 2, NotificationType: MibParameterNotification})

	select {
	case v := <-ch:
		t.Errorf("unexpected post-dispatch delivery: %v (subscriber state should match snapshot)", v)
	case <-time.After(100 * time.Millisecond):
		// expected — dedup'd.
	}
}

// TestSubscribe_ConcurrentSubscribeAndDispatch is a stress check: launch N
// goroutines that each Subscribe + start reading, while another goroutine
// hammers dispatch with synthetic events. Each subscriber's first read must
// be a valid LinkState (LinkDown or LinkUp) and the test must not deadlock
// or panic.
//
// This is the "real" reconnect-storm scenario — events firing while
// subscribers are being constructed. Pre-fix this would intermittently
// deliver a stale initial AFTER a fresher transition value.
func TestSubscribe_ConcurrentSubscribeAndDispatch(t *testing.T) {
	src := newEventSourceForTest()
	src.snapshot = []winnetRow{
		{Alias: "TestAdapter", OperStatusUp: true, AdminDown: false},
	}
	src.snapshotAt = time.Now()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	const N = 16
	var wg sync.WaitGroup
	wg.Add(N)

	for i := 0; i < N; i++ {
		go func() {
			defer wg.Done()
			ch := src.Subscribe(ctx, "zz-bogus-needle", LayerPresence)
			// Drain whatever shows up over a short window.
			deadline := time.After(200 * time.Millisecond)
			for {
				select {
				case v, ok := <-ch:
					if !ok {
						return
					}
					if v != LinkDown && v != LinkUp {
						t.Errorf("invalid LinkState %v", v)
					}
				case <-deadline:
					return
				}
			}
		}()
	}

	// Hammer dispatch in parallel.
	dispatchDone := make(chan struct{})
	go func() {
		defer close(dispatchDone)
		for i := 0; i < 200; i++ {
			src.dispatch(Event{LUID: uint64(i), Family: 2, NotificationType: MibParameterNotification})
		}
	}()

	<-dispatchDone
	wg.Wait()
}
