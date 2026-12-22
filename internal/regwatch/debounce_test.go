package regwatch

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"
)

// debounceWindow is the trailing-edge window used across these tests.
// Small enough to keep the test wall-clock under a second, large enough
// that the scheduler reliably distinguishes "burst" from "single fire"
// on a busy CI box.
const debounceWindow = 20 * time.Millisecond

// readWithTimeout returns true if a value (or close) is observed on
// `ch` within `d`. Used everywhere to keep the test wall-clock bounded
// even when Debounce semantics regress.
func readWithTimeout(t *testing.T, ch <-chan struct{}, d time.Duration) (ok, closed bool) {
	t.Helper()
	select {
	case _, open := <-ch:
		return true, !open
	case <-time.After(d):
		return false, false
	}
}

// drainWithTimeout returns the number of struct{}{} values observed on
// `ch` within `d`. Used to assert burst-collapse — N inputs in a burst
// must produce exactly 1 output value plus a quiescent channel.
func drainWithTimeout(t *testing.T, ch <-chan struct{}, d time.Duration) int {
	t.Helper()
	deadline := time.After(d)
	count := 0
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return count
			}
			count++
		case <-deadline:
			return count
		}
	}
}

// TestDebounce_SingleEventFires verifies the happy path: one input ->
// one trailing-edge output after `window`.
func TestDebounce_SingleEventFires(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	in := make(chan struct{}, 1)
	out := Debounce(ctx, in, debounceWindow)

	in <- struct{}{}

	// Before the window elapses, nothing should be readable. Use a
	// fraction of the window so we don't race against scheduler
	// jitter inflating the window.
	if got, _ := readWithTimeout(t, out, debounceWindow/4); got {
		t.Fatalf("output fired before debounce window elapsed")
	}

	// After the window elapses, exactly one event should arrive.
	if got, closed := readWithTimeout(t, out, debounceWindow*4); !got || closed {
		t.Fatalf("expected single event after window; got=%v closed=%v", got, closed)
	}

	// Quiescent state — no extra events.
	if n := drainWithTimeout(t, out, debounceWindow*2); n != 0 {
		t.Fatalf("expected quiescent output after single emit; got %d extra events", n)
	}
}

// TestDebounce_BurstCollapses verifies the core trailing-edge
// invariant: N rapid inputs collapse to exactly one trailing-edge
// output.
func TestDebounce_BurstCollapses(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	in := make(chan struct{}, 5)
	out := Debounce(ctx, in, debounceWindow)

	for i := 0; i < 5; i++ {
		in <- struct{}{}
	}

	// Total wait: window for the trailing edge plus a generous
	// scheduling buffer. Then drain — a correct implementation
	// produces exactly one event.
	time.Sleep(debounceWindow + debounceWindow/2)
	count := drainWithTimeout(t, out, debounceWindow)

	if count != 1 {
		t.Fatalf("expected 1 trailing-edge event after burst of 5; got %d", count)
	}
}

// manualTimer is a debounceTimer the test fires by hand: it never fires on
// its own, so "the window has not elapsed yet" is a fact rather than a race
// against the scheduler. armed receives one signal every time Debounce arms or
// re-arms the window, which is how the test knows the goroutine has consumed
// an input.
type manualTimer struct {
	mu    sync.Mutex
	c     chan time.Time
	fired bool
	armed chan struct{}
}

func newManualTimer(armed chan struct{}) *manualTimer {
	return &manualTimer{c: make(chan time.Time, 1), armed: armed}
}

func (m *manualTimer) C() <-chan time.Time { return m.c }

// Stop mirrors time.Timer: false means the timer had already fired, which is
// the signal Debounce uses to drain the stale tick.
func (m *manualTimer) Stop() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.fired
}

func (m *manualTimer) Reset(time.Duration) bool {
	m.mu.Lock()
	m.fired = false
	m.mu.Unlock()
	m.notifyArmed()
	return true
}

// fire makes the window elapse at a moment the test chooses.
func (m *manualTimer) fire() {
	m.mu.Lock()
	m.fired = true
	m.mu.Unlock()
	m.c <- time.Now()
}

func (m *manualTimer) notifyArmed() {
	select {
	case m.armed <- struct{}{}:
	default:
	}
}

// TestDebounce_CtxCancelMidBurst verifies that cancelling ctx while a
// burst is pending closes the output channel without leaking the
// pending event.
//
// The window is driven by manualTimer, not by wall-clock: the sleep-based
// version of this test failed under a loaded `go test ./...` because the
// debounce goroutine could be scheduled after the real 20 ms window had
// already elapsed, and select then had both a tick and a cancel ready — a
// correct implementation reported as "leaked a debounced event" (B136).
func TestDebounce_CtxCancelMidBurst(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())

	armed := make(chan struct{}, 8)
	timer := newManualTimer(armed)

	in := make(chan struct{}, 3)
	out := debounceWith(ctx, in, debounceWindow, func(time.Duration) debounceTimer {
		timer.notifyArmed()
		return timer
	})

	in <- struct{}{}
	<-armed // first input armed the window
	in <- struct{}{}
	<-armed // second input reset it: the burst is pending, the timer has not fired

	cancel()

	select {
	case _, ok := <-out:
		if ok {
			t.Fatal("ctx-cancel mid-burst leaked a debounced event")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("output channel did not close within 2s after ctx-cancel")
	}
}

// TestDebounce_BurstCollapsesToOneEventOnTheSameTimer is the positive twin of
// the test above on the same seam: three inputs arm/re-arm one window, and the
// single tick that follows produces exactly one event.
func TestDebounce_BurstCollapsesToOneEventOnTheSameTimer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	armed := make(chan struct{}, 8)
	timer := newManualTimer(armed)

	in := make(chan struct{}, 3)
	out := debounceWith(ctx, in, debounceWindow, func(time.Duration) debounceTimer {
		timer.notifyArmed()
		return timer
	})

	for i := 0; i < 3; i++ {
		in <- struct{}{}
		<-armed
	}
	timer.fire()

	if ok, closed := readWithTimeout(t, out, 2*time.Second); !ok || closed {
		t.Fatalf("want one trailing-edge event after the window elapsed (ok=%v closed=%v)", ok, closed)
	}
	if n := drainWithTimeout(t, out, debounceWindow*2); n != 0 {
		t.Fatalf("burst of 3 produced %d extra events, want exactly one in total", n)
	}
}

// TestDebounce_InputCloseFlushesPending verifies the upstream-close
// path: a pending debounce is flushed once before the output channel
// closes.
func TestDebounce_InputCloseFlushesPending(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	in := make(chan struct{}, 1)
	out := Debounce(ctx, in, debounceWindow)

	in <- struct{}{}
	// Close before window elapses — pending event should still
	// flush before close.
	time.Sleep(debounceWindow / 4)
	close(in)

	// First read: must see the flushed event.
	v, ok := <-out
	_ = v
	if !ok {
		t.Fatalf("output closed without flushing pending event on upstream close")
	}

	// Second read: must observe the closed channel promptly.
	select {
	case _, open := <-out:
		if open {
			t.Fatalf("expected channel close after flush; got extra value")
		}
	case <-time.After(debounceWindow * 4):
		t.Fatalf("channel did not close after flush within deadline")
	}
}

// TestDebounce_InputCloseQuiescentClosesImmediately verifies that
// when input closes with no pending event the output closes without
// emitting a spurious one.
func TestDebounce_InputCloseQuiescentClosesImmediately(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	in := make(chan struct{})
	out := Debounce(ctx, in, debounceWindow)

	close(in)

	// First read must be a close, not a value.
	select {
	case v, ok := <-out:
		if ok {
			_ = v
			t.Fatalf("spurious event emitted on quiescent input close")
		}
	case <-time.After(debounceWindow * 4):
		t.Fatalf("channel did not close after quiescent input close")
	}
}

// TestDebounce_QuiescentChannelDoesNotLeakGoroutine verifies that a
// long-quiescent debounce goroutine exits cleanly on ctx-cancel.
// Counts goroutines before and after to catch a stray timer loop.
func TestDebounce_QuiescentChannelDoesNotLeakGoroutine(t *testing.T) {
	before := runtime.NumGoroutine()

	ctx, cancel := context.WithCancel(context.Background())
	in := make(chan struct{})
	out := Debounce(ctx, in, debounceWindow)

	// Let the goroutine settle in its select-block.
	time.Sleep(debounceWindow / 2)

	cancel()

	// Wait for the output channel to close — that's the goroutine's
	// last act before return.
	select {
	case _, open := <-out:
		if open {
			t.Fatalf("expected close after ctx-cancel; got value")
		}
	case <-time.After(debounceWindow * 4):
		t.Fatalf("channel did not close after ctx-cancel")
	}

	// Give the runtime a tick to reclaim the exited goroutine before
	// counting. Goroutine count is inherently noisy on a parallel
	// test runner; we only assert "did not grow by N" not "exactly
	// equal".
	time.Sleep(10 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+1 {
		t.Fatalf("goroutine leak suspected: before=%d after=%d", before, after)
	}
}

// TestDebounce_BurstThenQuietThenBurst verifies the debounce state
// resets correctly: after one trailing-edge fire and a quiet period,
// a second burst produces a second trailing-edge fire.
func TestDebounce_BurstThenQuietThenBurst(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	in := make(chan struct{}, 3)
	out := Debounce(ctx, in, debounceWindow)

	// First burst.
	for i := 0; i < 3; i++ {
		in <- struct{}{}
	}
	if got, _ := readWithTimeout(t, out, debounceWindow*4); !got {
		t.Fatalf("first burst produced no output")
	}

	// Quiet period (longer than debounce window).
	time.Sleep(debounceWindow * 2)

	// Second burst.
	for i := 0; i < 3; i++ {
		in <- struct{}{}
	}
	if got, _ := readWithTimeout(t, out, debounceWindow*4); !got {
		t.Fatalf("second burst produced no output — state did not reset")
	}
}
