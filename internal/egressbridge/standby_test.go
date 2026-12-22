package egressbridge

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
)

// runStandby launches the floating front on addr with a fast cadence and
// returns once the goroutine is started. Cleanup joins it before restoring
// any beacon stub.
func runStandby(t *testing.T, addr, upstream, beacon string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		RunStandby(ctx, StandbyOptions{
			Options:       Options{Listen: addr, Upstream: upstream, HoldTimeout: time.Second},
			OwnerBeacon:   beacon,
			ProbeInterval: 20 * time.Millisecond,
			HandbackAfter: 2,
		}, zerolog.Nop(), events.NewBus())
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

// waitPort waits until addr is (or is not) accepting, and reports whether the
// wanted state was reached before the deadline.
func waitPort(addr string, want bool, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
		}
		if (err == nil) == want {
			return true
		}
		time.Sleep(10 * time.Millisecond)
	}
	return false
}

// A shared address nobody holds is served by the standby — that is the whole
// point: the consumer's single proxy address stays answerable when its usual
// owner is gone.
func TestStandby_TakesOverFreeAddress(t *testing.T) {
	up, stop := mockConnectUpstream(t)
	defer stop()
	shared := freeAddr(t)

	runStandby(t, shared, up, "")

	if !waitPort(shared, true, 2*time.Second) {
		t.Fatal("standby never took over the free shared address")
	}
	c, _, resp := connectViaBridge(t, shared, "example.com:443")
	defer c.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT through standby = %d, want 200", resp.StatusCode)
	}
}

// While the usual owner holds the address, the standby must be invisible: no
// bind, no takeover, and (checked by the caller's log expectations) no alert —
// "not owning it" is the healthy state, and an alert here would fire forever.
// When the owner dies, the standby takes over within a couple of probes.
func TestStandby_WaitsForOwnerThenTakesOver(t *testing.T) {
	up, stopUp := mockConnectUpstream(t)
	defer stopUp()
	shared := freeAddr(t)

	// The "owner": a plain listener squatting the shared address.
	owner, err := net.Listen("tcp", shared)
	if err != nil {
		t.Fatalf("owner listen: %v", err)
	}
	go func() {
		for {
			c, err := owner.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	runStandby(t, shared, up, "")
	time.Sleep(200 * time.Millisecond) // several probe intervals

	// The owner still holds it: a CONNECT gets no proxy answer (owner closes).
	c, err := net.DialTimeout("tcp", shared, time.Second)
	if err != nil {
		t.Fatalf("owner should still be accepting: %v", err)
	}
	c.Close()

	owner.Close()
	if !waitPort(shared, true, 2*time.Second) {
		t.Fatal("standby did not take over after the owner released the address")
	}
	cc, _, resp := connectViaBridge(t, shared, "example.com:443")
	defer cc.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT after takeover = %d, want 200", resp.StatusCode)
	}
}

// Handback: the owner's beacon coming back means it is alive but cannot bind
// because we hold the address. The standby must release it — otherwise a
// single owner crash would permanently move the durable address into the
// process that is least durable.
func TestStandby_HandsBackWhenOwnerBeaconReturns(t *testing.T) {
	up, stopUp := mockConnectUpstream(t)
	defer stopUp()

	var beaconAlive atomic.Bool
	origDial := dialBeacon
	dialBeacon = func(context.Context, string) bool { return beaconAlive.Load() }
	t.Cleanup(func() { dialBeacon = origDial })

	opts := Options{Listen: "127.0.0.1:0", Upstream: up, HoldTimeout: time.Second}
	ln, err := Listen(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	opts.Listen = ln.Addr().String()
	s := standby{
		opts: StandbyOptions{
			Options:       opts,
			OwnerBeacon:   "127.0.0.1:1", // the stub decides whether the beacon answers
			ProbeInterval: 20 * time.Millisecond,
			HandbackAfter: 2,
		},
		log: zerolog.Nop(),
		bus: events.NewBus(),
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	done := make(chan struct{})
	var handedBack bool
	go func() {
		defer close(done)
		handedBack = s.serveUntilHandback(ctx, ln)
	}()
	defer func() {
		cancel()
		<-done
	}()

	c, _, resp := connectViaBridge(t, opts.Listen, "example.com:443")
	defer c.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT through standby = %d, want 200", resp.StatusCode)
	}

	beaconAlive.Store(true)
	// Wait on the completed serving cycle instead of trying to catch the
	// brief grace interval before the loop binds the address again.
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("standby did not finish serving after the beacon returned")
	}
	if !handedBack {
		t.Fatal("standby exited without handing back the address")
	}
	reclaimed, err := Listen(opts)
	if err != nil {
		t.Fatalf("reclaim shared address after handback: %v", err)
	}
	_ = reclaimed.Close()
}

// No beacon configured means there is no way to learn that the owner is back,
// so the standby keeps the address instead of guessing. Releasing it on a
// timer would drop traffic on the floor for nobody.
func TestStandby_KeepsAddressWithoutBeacon(t *testing.T) {
	up, stopUp := mockConnectUpstream(t)
	defer stopUp()
	shared := freeAddr(t)

	runStandby(t, shared, up, "")
	if !waitPort(shared, true, 2*time.Second) {
		t.Fatal("standby never took over")
	}
	time.Sleep(300 * time.Millisecond) // many probe intervals
	if _, err := net.Listen("tcp", shared); err == nil {
		t.Fatal("standby released the address with no beacon configured")
	}
}

// Anti-flap: an owner that answers its beacon but never claims the address
// would otherwise make the standby hand back and retake it forever, cutting
// accepts on every cycle. After retakeLimit quick retakes the standby keeps
// the address.
func TestStandby_StopsHandingBackToAnOwnerThatNeverClaims(t *testing.T) {
	up, stopUp := mockConnectUpstream(t)
	defer stopUp()
	shared := freeAddr(t)

	origDial := dialBeacon
	dialBeacon = func(context.Context, string) bool { return true } // always "alive", never claims
	t.Cleanup(func() { dialBeacon = origDial })

	runStandby(t, shared, up, "127.0.0.1:1")

	// Give it enough time for retakeLimit handback/retake cycles plus slack.
	time.Sleep(1500 * time.Millisecond)

	// Once suppression is on, the address stays served: sampling it repeatedly
	// must not find a window where nobody listens.
	misses := 0
	for i := 0; i < 20; i++ {
		if ln, err := net.Listen("tcp", shared); err == nil {
			misses++
			ln.Close()
		}
		time.Sleep(20 * time.Millisecond)
	}
	if misses > 1 {
		t.Fatalf("standby kept flapping the shared address (%d free samples out of 20)", misses)
	}
}
