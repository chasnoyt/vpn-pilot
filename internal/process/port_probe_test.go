package process

import (
	"context"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

// up / down build scripted prober results. downRefused is the "listener really
// gone" shape, downStalled the "socket listens but never accepts" shape.
func upResult(lat time.Duration) ProbeResult { return ProbeResult{Up: true, Latency: lat} }
func downRefused() ProbeResult {
	return ProbeResult{Refused: true, Err: syscall.ECONNREFUSED, Latency: time.Millisecond}
}
func downStalled(after time.Duration) ProbeResult {
	return ProbeResult{TimedOut: true, Latency: after, Err: errTimeoutStub{}}
}

type errTimeoutStub struct{}

func (errTimeoutStub) Error() string { return "i/o timeout" }
func (errTimeoutStub) Timeout() bool { return true }

// scriptProber replays results in order, repeating the last one forever.
func scriptProber(script ...ProbeResult) (portProber, func() int) {
	idx := 0
	return func(_ int, _ time.Duration) ProbeResult {
			r := script[min(idx, len(script)-1)]
			idx++
			return r
		}, func() int {
			return idx
		}
}

func shrinkConfirmDelay(t *testing.T) {
	t.Helper()
	orig := probeConfirmDelay
	probeConfirmDelay = time.Millisecond
	t.Cleanup(func() { probeConfirmDelay = orig })
}

// Integration test against a real loopback listener — the one case where a real
// network round-trip is cheaper and less fragile than mocking.
func TestWatchPort_DetectsListenerComingUpAndDown(t *testing.T) {
	shrinkConfirmDelay(t)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := WatchPort(ctx, port, 20*time.Millisecond)

	// Initial state: listener is up.
	select {
	case s := <-ch:
		if s != LinkUp {
			t.Fatalf("initial: got %v, want LinkUp", s)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("timed out waiting for initial LinkUp")
	}

	// Close listener; next poll should see LinkDown.
	ln.Close()
	select {
	case s := <-ch:
		if s != LinkDown {
			t.Errorf("after close: got %v, want LinkDown", s)
		}
	case <-time.After(2 * time.Second):
		t.Error("timed out waiting for LinkDown after listener close")
	}
}

// A real closed port must classify as Refused, not TimedOut — that distinction
// is the whole point of ProbeResult, and it is platform-specific errno work.
func TestProbeLoopback_ClosedPortIsRefusedNotTimeout(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	r := probeLoopback(port, DefaultDialTimeout)
	if r.Up {
		t.Fatalf("closed port reported Up: %+v", r)
	}
	if r.TimedOut {
		t.Errorf("closed port classified as TimedOut, want Refused: %+v", r)
	}
	if !r.Refused {
		t.Errorf("closed port not classified as Refused: %+v (err=%v)", r, r.Err)
	}
}

func TestClassifyDialError_TimeoutWins(t *testing.T) {
	r := classifyDialError(&net.OpError{Op: "dial", Err: errTimeoutStub{}}, 1500*time.Millisecond)
	if !r.TimedOut || r.Refused {
		t.Fatalf("timeout misclassified: %+v", r)
	}
	// The wording matters: it is what the operator reads in watchdog.log.
	if got := r.Describe(); !strings.Contains(got, "still listening") {
		t.Errorf("Describe() = %q, want it to say the socket is still listening", got)
	}
}

func TestClassifyDialError_WinsockRefusedIsRecognised(t *testing.T) {
	// Windows reports a refused connect as raw winsock 10061, which is NOT
	// equal to syscall.ECONNREFUSED on that platform.
	r := classifyDialError(&net.OpError{Op: "dial", Err: syscall.Errno(10061)}, time.Millisecond)
	if !r.Refused || r.TimedOut {
		t.Fatalf("winsock refusal misclassified: %+v", r)
	}
}

// Scripted prober test — no real sockets, so it's fast and deterministic.
func TestWatchPort_ScriptedTransitions(t *testing.T) {
	shrinkConfirmDelay(t)

	// down(x2 confirm), up, up, down(x2 confirm) — emissions [down, up, down].
	probe, _ := scriptProber(
		downRefused(), downRefused(), // initial verdict: Down
		upResult(time.Millisecond),   // -> Up
		upResult(time.Millisecond),   // still Up (no emission)
		downRefused(), downRefused(), // -> Down
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := watchPortWith(ctx, 9999, 5*time.Millisecond, time.Millisecond, probe, nil)

	got := collect(ch, 3, 2*time.Second)
	want := []LinkState{LinkDown, LinkUp, LinkDown}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("transition %d: got %v, want %v", i, got[i], want[i])
		}
	}
}

// The debounce is the fix for the false "listener dropped": a single failed
// dial followed by a successful retry must NOT publish LinkDown.
func TestWatchPort_SingleFailedDialDoesNotPublishDown(t *testing.T) {
	shrinkConfirmDelay(t)

	probe, calls := scriptProber(
		upResult(time.Millisecond),         // initial: Up
		downStalled(1500*time.Millisecond), // one stall...
		upResult(2*time.Millisecond),       // ...confirmed away by the retry
		upResult(time.Millisecond),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := watchPortWith(ctx, 9999, 5*time.Millisecond, time.Millisecond, probe, nil)

	if s := <-ch; s != LinkUp {
		t.Fatalf("initial: got %v, want LinkUp", s)
	}
	select {
	case s := <-ch:
		t.Fatalf("published %v after a single failed dial; debounce should have absorbed it", s)
	case <-time.After(200 * time.Millisecond):
	}
	if calls() < 3 {
		t.Errorf("prober called %d times, expected the confirmation retry to run", calls())
	}
}

// The sink is how an activator learns *why* the port went down.
func TestWatchPortDiag_SinkReportsClassification(t *testing.T) {
	shrinkConfirmDelay(t)

	probe, _ := scriptProber(
		upResult(3*time.Millisecond),
		downStalled(1500*time.Millisecond), downStalled(1500*time.Millisecond),
	)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	seen := make(chan ProbeResult, 8)
	ch := watchPortWith(ctx, 9999, 5*time.Millisecond, time.Millisecond, probe, func(r ProbeResult) {
		select {
		case seen <- r:
		default:
		}
	})

	if s := <-ch; s != LinkUp {
		t.Fatalf("initial: got %v, want LinkUp", s)
	}
	first := <-seen
	if !first.Up || first.Latency != 3*time.Millisecond {
		t.Errorf("initial sink result: got %+v, want Up with 3ms latency", first)
	}

	if s := <-ch; s != LinkDown {
		t.Fatalf("second: got %v, want LinkDown", s)
	}
	down := <-seen
	if !down.TimedOut || down.Refused {
		t.Errorf("down sink result: got %+v, want TimedOut", down)
	}
	if down.Attempts != probeConfirmAttempts {
		t.Errorf("down attempts: got %d, want %d", down.Attempts, probeConfirmAttempts)
	}
}

func TestWatchPort_ClosesOnContextCancel(t *testing.T) {
	shrinkConfirmDelay(t)

	probe, _ := scriptProber(downRefused())
	ctx, cancel := context.WithCancel(context.Background())

	ch := watchPortWith(ctx, 9999, 10*time.Millisecond, time.Millisecond, probe, nil)
	<-ch // drain initial
	cancel()

	deadline := time.After(500 * time.Millisecond)
	for {
		select {
		case _, ok := <-ch:
			if !ok {
				return
			}
		case <-deadline:
			t.Fatal("channel did not close after cancel")
		}
	}
}

func shrinkStaleTickDebt(t *testing.T, d time.Duration) {
	t.Helper()
	orig := probeStaleTickDebt
	probeStaleTickDebt = d
	t.Cleanup(func() { probeStaleTickDebt = orig })
}

// A Down verdict collected across a host stall must NOT flip the state: the box
// froze the watcher, so the probe measured the freeze, not the listener. This is
// what mis-attributed the host's multi-second pauses to Karing's listener.
func TestWatchPort_StaleTickSuppressesDownAndReportsIndeterminate(t *testing.T) {
	shrinkConfirmDelay(t)
	shrinkStaleTickDebt(t, 20*time.Millisecond)

	// call 1 (initial)  -> Up, fast
	// call 2 (tick)     -> Up, but blocks past the interval, so the NEXT tick is
	//                      received stale — the stand-in for the host freezing the
	//                      watcher between ticks
	// call 3+ (ticks)   -> Down, fast
	calls := 0
	probe := func(_ int, _ time.Duration) ProbeResult {
		calls++
		switch calls {
		case 1:
			return upResult(time.Millisecond)
		case 2:
			time.Sleep(60 * time.Millisecond)
			return upResult(time.Millisecond)
		default:
			return downRefused()
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	seen := make(chan ProbeResult, 16)
	ch := watchPortWith(ctx, 9999, 10*time.Millisecond, time.Millisecond, probe, func(r ProbeResult) {
		select {
		case seen <- r:
		default:
		}
	})

	if s := <-ch; s != LinkUp {
		t.Fatalf("initial: got %v, want LinkUp", s)
	}
	<-seen // initial Up diagnosis

	// The stale tick must report Indeterminate through the sink and publish
	// nothing; the following fresh tick is the one allowed to declare Down.
	deadline := time.After(3 * time.Second)
	var sawIndeterminate bool
	for {
		select {
		case r := <-seen:
			switch {
			case r.Indeterminate:
				if r.LateBy < probeStaleTickDebt {
					t.Errorf("Indeterminate with LateBy=%v, want >= %v", r.LateBy, probeStaleTickDebt)
				}
				if !strings.Contains(r.Describe(), "inconclusive") {
					t.Errorf("Describe() = %q, want it to name the host stall", r.Describe())
				}
				sawIndeterminate = true
			case !r.Up:
				if !sawIndeterminate {
					t.Fatal("a Down transition was published before any Indeterminate report — the stall was attributed to the listener")
				}
				return // stall suppressed first, then the honest Down: correct
			}
		case <-deadline:
			t.Fatalf("no verdict within the deadline (sawIndeterminate=%v)", sawIndeterminate)
		}
	}
}

// The stall guard must not fire on the watcher's OWN sampling cost, or a slow
// dial would make a genuinely dead port unreportable forever.
func TestWatchPort_SlowProberStillPublishesDown(t *testing.T) {
	shrinkConfirmDelay(t)

	probe := func(_ int, _ time.Duration) ProbeResult {
		time.Sleep(30 * time.Millisecond) // longer than the interval below
		return downRefused()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch := watchPortWith(ctx, 9999, 10*time.Millisecond, time.Millisecond, probe, nil)
	select {
	case s := <-ch:
		if s != LinkDown {
			t.Fatalf("got %v, want LinkDown", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a dead port was never reported Down (stall guard too aggressive?)")
	}
}
