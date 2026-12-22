package ipnotify

import (
	"context"
	"sync"
	"testing"
	"time"
)

// fakeChecker scripts an AdapterChecker so a test can drive Subscribe through
// a predetermined sequence of presence values without touching any OS. Once
// the script is exhausted the last value repeats — same semantics as the
// process package's fakeChecker (the tests this file ports from).
func fakeChecker(script []bool) (AdapterChecker, func() int) {
	var (
		mu   sync.Mutex
		idx  int
		last bool
	)
	if len(script) > 0 {
		last = script[0]
	}
	checker := func(_ string, _ Layer) bool {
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

func TestPollingSource_PreservesInitialPublish(t *testing.T) {
	// Producer contract: Subscribe must publish the initial state
	// synchronously before returning. Consumers (activator/launch,
	// activator/attach) rely on this for their first-tick logic.
	check, _ := fakeChecker([]bool{true})
	src := NewPollingSource(check, 10*time.Millisecond)
	defer src.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := src.Subscribe(ctx, "x", LayerPresence)

	got := collect(ch, 1, 500*time.Millisecond)
	if len(got) != 1 || got[0] != LinkUp {
		t.Errorf("initial state: got %v, want [LinkUp]", got)
	}
}

func TestPollingSource_EmitsTransitions(t *testing.T) {
	// Script: checker flips up→down→up across consecutive polls. The
	// emitted sequence must collapse to exactly those three transitions
	// (initial + two flips), no dups, no extras.
	check, _ := fakeChecker([]bool{true, false, true})
	src := NewPollingSource(check, 10*time.Millisecond)
	defer src.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := src.Subscribe(ctx, "x", LayerPresence)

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

func TestPollingSource_DedupsDuplicates(t *testing.T) {
	// Steady-up adapter: after the initial publish, no further sends
	// should happen even though the checker is polled every tick.
	check, _ := fakeChecker([]bool{true, true, true, true, true})
	src := NewPollingSource(check, 10*time.Millisecond)
	defer src.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ch := src.Subscribe(ctx, "x", LayerPresence)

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

func TestPollingSource_ClosesOnCtxCancel(t *testing.T) {
	// ctx-cancel must close the subscription channel so consumers can
	// detect shutdown via `s, ok := <-ch`.
	check, _ := fakeChecker([]bool{true})
	src := NewPollingSource(check, 10*time.Millisecond)
	defer src.Close()

	ctx, cancel := context.WithCancel(context.Background())
	ch := src.Subscribe(ctx, "x", LayerPresence)

	// Drain initial.
	<-ch
	cancel()

	deadline := time.After(500 * time.Millisecond)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return // channel closed — test passes
			}
		case <-deadline:
			t.Fatal("channel did not close after ctx cancel")
		}
	}
}

func TestPollingSource_HonorsInterval(t *testing.T) {
	// interval=0 must fall back to DefaultPollInterval (5 s), not
	// busy-loop. With a 50 ms ctx, that's exactly 1 checker call (the
	// initial state) — if the fallback didn't apply we'd see thousands.
	check, count := fakeChecker([]bool{true})
	src := NewPollingSource(check, 0)
	defer src.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	ch := src.Subscribe(ctx, "x", LayerPresence)

	for range ch {
	}

	if c := count(); c > 5 {
		t.Errorf("interval fallback not applied: %d checker calls in 50ms", c)
	}
}

func TestPollingSource_SubscribeRawReturnsErrNotSupported(t *testing.T) {
	// The polling source has no raw firehose — B83 (wintunguard) must
	// fall back to its own polling path when it sees ErrNotSupported.
	src := NewPollingSource(nil, 10*time.Millisecond)
	defer src.Close()

	ch, err := src.SubscribeRaw(context.Background())
	if err == nil {
		t.Fatal("SubscribeRaw on polling source: expected ErrNotSupported, got nil")
	}
	if ch != nil {
		t.Errorf("SubscribeRaw on polling source: expected nil channel, got %v", ch)
	}
}

func TestPollingSource_RespectsLayer(t *testing.T) {
	// A checker that asserts the Layer argument is propagated all the
	// way through Subscribe. Both layers must reach the same checker
	// closure with their respective Layer value.
	var seen []Layer
	var mu sync.Mutex
	check := func(_ string, l Layer) bool {
		mu.Lock()
		seen = append(seen, l)
		mu.Unlock()
		return false
	}
	src := NewPollingSource(check, 10*time.Millisecond)
	defer src.Close()

	ctxP, cancelP := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelP()
	chP := src.Subscribe(ctxP, "x", LayerPresence)
	for range chP {
	}

	ctxO, cancelO := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelO()
	chO := src.Subscribe(ctxO, "x", LayerOperational)
	for range chO {
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) == 0 {
		t.Fatal("checker was never called")
	}
	hasP, hasO := false, false
	for _, l := range seen {
		if l == LayerPresence {
			hasP = true
		}
		if l == LayerOperational {
			hasO = true
		}
	}
	if !hasP || !hasO {
		t.Errorf("layers not propagated: seen=%v", seen)
	}
}

func TestNew_PollModeReturnsPollingSource(t *testing.T) {
	src, err := New("poll", nil)
	if err != nil {
		t.Fatalf("New(\"poll\"): unexpected error %v", err)
	}
	defer src.Close()
	if _, ok := src.(*pollingSource); !ok {
		t.Errorf("New(\"poll\"): want *pollingSource, got %T", src)
	}
}

func TestNew_UnknownModeReturnsError(t *testing.T) {
	src, err := New("garbage", nil)
	if err == nil {
		t.Fatal("New(\"garbage\"): expected error, got nil")
	}
	if src != nil {
		t.Errorf("New(\"garbage\"): expected nil source, got %v", src)
	}
}

func TestNew_AutoModeFallsBackOnNonWindows(t *testing.T) {
	// On non-Windows the event source is hard-coded to fail (see
	// source_other.go), so auto must transparently fall through to the
	// polling source. On Windows, auto may return either eventSource
	// (preferred) or pollingSource (if iphlpapi rejects) — both are
	// acceptable; we only assert the call succeeds and yields a Source.
	src, err := New("auto", nil)
	if err != nil {
		t.Fatalf("New(\"auto\"): unexpected error %v", err)
	}
	if src == nil {
		t.Fatal("New(\"auto\"): nil source")
	}
	defer src.Close()
}

func TestNew_EmptyModeIsAuto(t *testing.T) {
	src, err := New("", nil)
	if err != nil {
		t.Fatalf("New(\"\"): unexpected error %v", err)
	}
	if src == nil {
		t.Fatal("New(\"\"): nil source")
	}
	defer src.Close()
}

func TestLinkStateString(t *testing.T) {
	// Cheap sanity: the String() method backs log lines like
	// "adapter %q transitioned to %s". Two ways for that to break: rename
	// the constants without updating the switch, or add a new state and
	// forget the case. The "?" default catches the latter at test time.
	cases := []struct {
		s    LinkState
		want string
	}{
		{LinkUp, "up"},
		{LinkDown, "down"},
		{LinkState(42), "?"},
	}
	for _, c := range cases {
		if got := c.s.String(); got != c.want {
			t.Errorf("LinkState(%d).String() = %q, want %q", c.s, got, c.want)
		}
	}
}

func TestLayerString(t *testing.T) {
	cases := []struct {
		l    Layer
		want string
	}{
		{LayerPresence, "presence"},
		{LayerOperational, "operational"},
		{Layer(42), "?"},
	}
	for _, c := range cases {
		if got := c.l.String(); got != c.want {
			t.Errorf("Layer(%d).String() = %q, want %q", c.l, got, c.want)
		}
	}
}
