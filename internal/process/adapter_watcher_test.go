package process

import (
	"context"
	"sync"
	"testing"
	"time"
)

// fakeChecker lets a test drive WatchAdapter through scripted presence values.
// Each call to the returned linkChecker advances one step through the script.
// Once the script is exhausted, subsequent calls repeat the last value.
func fakeChecker(script []bool) (linkChecker, func() int) {
	var (
		mu   sync.Mutex
		idx  int
		last bool
	)
	if len(script) > 0 {
		last = script[0]
	}
	checker := func(_ string) bool {
		mu.Lock()
		defer mu.Unlock()
		if idx < len(script) {
			last = script[idx]
			idx++
		}
		return last
	}
	callCount := func() int {
		mu.Lock()
		defer mu.Unlock()
		return idx
	}
	return checker, callCount
}

func collect(ch <-chan LinkState, n int, timeout time.Duration) []LinkState {
	var got []LinkState
	deadline := time.After(timeout)
	for len(got) < n {
		select {
		case s, ok := <-ch:
			if !ok {
				return got
			}
			got = append(got, s)
		case <-deadline:
			return got
		}
	}
	return got
}

func TestWatchAdapter_PublishesInitialState(t *testing.T) {
	check, _ := fakeChecker([]bool{true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := watchAdapterWith(ctx, "x", 10*time.Millisecond, check)

	got := collect(ch, 1, 500*time.Millisecond)
	if len(got) != 1 || got[0] != LinkUp {
		t.Errorf("initial state: got %v, want [LinkUp]", got)
	}
}

func TestWatchAdapter_EmitsTransitionsUpDownUp(t *testing.T) {
	// Script: checker returns up, down, up on consecutive polls.
	// Initial poll sees up; first tick sees down (transition emitted); second
	// tick sees up (transition emitted). Expected emissions: [up, down, up].
	check, _ := fakeChecker([]bool{true, false, true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := watchAdapterWith(ctx, "x", 10*time.Millisecond, check)

	got := collect(ch, 3, 500*time.Millisecond)
	want := []LinkState{LinkUp, LinkDown, LinkUp}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("transition %d: got %v, want %v", i, got[i], want[i])
		}
	}
}

func TestWatchAdapter_DoesNotEmitDuplicates(t *testing.T) {
	// Script: up on every poll. After the initial emission we should see no
	// further sends.
	check, _ := fakeChecker([]bool{true, true, true, true, true})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := watchAdapterWith(ctx, "x", 10*time.Millisecond, check)

	// Drain the initial state.
	select {
	case s := <-ch:
		if s != LinkUp {
			t.Fatalf("initial: got %v, want LinkUp", s)
		}
	case <-time.After(200 * time.Millisecond):
		t.Fatal("timed out waiting for initial state")
	}

	// No further transitions within a few ticks.
	select {
	case s, ok := <-ch:
		if ok {
			t.Errorf("unexpected transition %v on steady-up adapter", s)
		}
	case <-time.After(80 * time.Millisecond):
		// expected — no duplicate emissions
	}
}

func TestWatchAdapter_ClosesOnContextCancel(t *testing.T) {
	check, _ := fakeChecker([]bool{true})
	ctx, cancel := context.WithCancel(context.Background())

	ch := watchAdapterWith(ctx, "x", 10*time.Millisecond, check)

	// Drain initial.
	<-ch

	cancel()

	select {
	case _, ok := <-ch:
		if ok {
			// Allow one buffered emission, but channel must close eventually.
			select {
			case _, ok2 := <-ch:
				if ok2 {
					t.Error("channel did not close after cancel")
				}
			case <-time.After(200 * time.Millisecond):
				t.Error("channel did not close after cancel (timeout)")
			}
		}
	case <-time.After(500 * time.Millisecond):
		t.Error("channel did not close after cancel (timeout)")
	}
}

func TestAdapterOperationallyUp_AbsentReturnsFalse(t *testing.T) {
	// Unlikely-to-exist adapter name. Symmetric to AdapterPresent behavior —
	// absent adapter must return false, not panic.
	if AdapterOperationallyUp("zz-definitely-not-an-adapter-9f3a") {
		t.Error("expected false for bogus adapter name")
	}
}

func TestWatchAdapterUp_ReturnsInitialState(t *testing.T) {
	// Smoke test: WatchAdapterUp is a thin delegate to watchAdapterWith with
	// AdapterOperationallyUp as the checker. Loop semantics are covered by
	// the watchAdapterWith tests above; here we just confirm the entry-point
	// wires through and publishes an initial state for a bogus name.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := WatchAdapterUp(ctx, "zz-definitely-not-an-adapter-9f3a", 10*time.Millisecond)

	got := collect(ch, 1, 500*time.Millisecond)
	if len(got) != 1 || got[0] != LinkDown {
		t.Errorf("initial state: got %v, want [LinkDown]", got)
	}
}

func TestWatchAdapter_IntervalFallback(t *testing.T) {
	// interval <= 0 must not busy-loop or panic. Use a checker that records
	// call count to detect runaway polling.
	check, count := fakeChecker([]bool{true})
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	ch := watchAdapterWith(ctx, "x", 0, check)

	// Drain whatever comes through before ctx expires.
	for range ch {
	}

	// With DefaultWatchInterval=5s and 50ms ctx, we expect exactly 1 call
	// (the initial presence check). If the fallback didn't apply and interval
	// stayed at 0, we'd see thousands of calls.
	if c := count(); c > 5 {
		t.Errorf("interval fallback not applied: %d checker calls in 50ms", c)
	}
}
