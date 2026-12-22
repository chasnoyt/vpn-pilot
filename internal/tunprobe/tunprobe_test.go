package tunprobe

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

func TestPeerAddress(t *testing.T) {
	cases := []struct {
		name string
		cidr string
		want string
		ok   bool
	}{
		{"default /30 block", "172.19.0.1/30", "172.19.0.2", true},
		{"other /30", "10.44.0.5/30", "10.44.0.6", true},
		{"/24 keeps room", "192.168.50.1/24", "192.168.50.2", true},
		// .2 is the broadcast of 172.19.0.0/30 only when the adapter took .1;
		// with .2 taken the derived .3 IS the broadcast and must be rejected
		// rather than probed.
		{"broadcast rejected", "172.19.0.2/30", "", false},
		{"outside the block", "192.168.50.255/24", "", false},
		{"malformed", "not-a-cidr", "", false},
		{"ipv6 unsupported", "fd00::1/64", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := PeerAddress(tc.cidr)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("PeerAddress(%q) = %q,%v; want %q,%v", tc.cidr, got, ok, tc.want, tc.ok)
			}
		})
	}
}

// probeWith builds a Prober whose two legs are canned.
func probeWith(udpOK bool, tcpErr error) *Prober {
	p := NewProber("172.19.0.2", 50*time.Millisecond)
	p.queryUDP = func(context.Context, string, time.Duration) (bool, error) { return udpOK, nil }
	p.dialTCP = func(context.Context, string, string) (net.Conn, error) {
		if tcpErr != nil {
			return nil, tcpErr
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	return p
}

func TestProbe_HealthyPlaneRaisesNothing(t *testing.T) {
	r := probeWith(true, nil).Probe(context.Background())
	if !r.UDPOK || !r.TCPOK {
		t.Fatalf("both legs should pass: %+v", r)
	}
	if r.TCPPlaneDead() {
		t.Fatal("a healthy plane must not report as dead")
	}
	if r.Cause != "" || r.Err != "" {
		t.Fatalf("healthy result must carry no cause/err: %+v", r)
	}
}

// The B133 signature: the TUN answers in-process over UDP while TCP never
// completes. This is the only combination the caller is allowed to report.
func TestProbe_UDPAliveTCPSilentIsThePlaneFailure(t *testing.T) {
	r := probeWith(true, context.DeadlineExceeded).Probe(context.Background())
	if !r.TCPPlaneDead() {
		t.Fatalf("want plane-dead verdict, got %+v", r)
	}
	if r.Cause != CauseTimeout {
		t.Fatalf("silence must classify as %q, got %q", CauseTimeout, r.Cause)
	}
}

// A RST is a different story from silence: something answered. Kept separate so
// the finding can say which one happened instead of guessing.
func TestProbe_RefusedIsClassifiedApartFromTimeout(t *testing.T) {
	for _, err := range []error{syscall.ECONNREFUSED, wsaeconnrefused} {
		r := probeWith(true, err).Probe(context.Background())
		if r.Cause != CauseRefused {
			t.Fatalf("err %v: want %q, got %q", err, CauseRefused, r.Cause)
		}
	}
}

// Both legs dead means the tunnel is down or the derived peer was never right —
// neither is this probe's finding, and TCPPlaneDead must not claim it.
func TestProbe_BothLegsDeadIsNotAPlaneFailure(t *testing.T) {
	r := probeWith(false, errors.New("network is unreachable")).Probe(context.Background())
	if r.TCPPlaneDead() {
		t.Fatalf("both-dead must not read as a plane failure: %+v", r)
	}
}

// UDP hijack gone but TCP fine is not a pattern this probe judges either.
func TestProbe_TCPAliveWithoutUDPIsSilent(t *testing.T) {
	r := probeWith(false, nil).Probe(context.Background())
	if r.TCPPlaneDead() {
		t.Fatalf("tcp-alive must never read as plane-dead: %+v", r)
	}
}

func TestProbe_NoPeerFailsFastWithoutDialing(t *testing.T) {
	p := NewProber("", time.Second)
	dialed := false
	p.dialTCP = func(context.Context, string, string) (net.Conn, error) { dialed = true; return nil, nil }
	p.queryUDP = func(context.Context, string, time.Duration) (bool, error) { dialed = true; return true, nil }
	r := p.Probe(context.Background())
	if dialed {
		t.Fatal("an empty peer must not touch the network")
	}
	if r.Cause != CauseError || r.TCPPlaneDead() {
		t.Fatalf("want inert error result, got %+v", r)
	}
}

// The legs run concurrently so a dead TCP plane does not serialise behind the
// UDP leg: total wall time stays inside one timeout budget, not two.
func TestProbe_LegsRunConcurrently(t *testing.T) {
	const leg = 120 * time.Millisecond
	p := NewProber("172.19.0.2", time.Second)
	p.queryUDP = func(context.Context, string, time.Duration) (bool, error) {
		time.Sleep(leg)
		return true, nil
	}
	p.dialTCP = func(context.Context, string, string) (net.Conn, error) {
		time.Sleep(leg)
		return nil, context.DeadlineExceeded
	}
	start := time.Now()
	_ = p.Probe(context.Background())
	if elapsed := time.Since(start); elapsed > 2*leg {
		t.Fatalf("legs appear serialised: %s for two %s legs", elapsed, leg)
	}
}
