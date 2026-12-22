package egress

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// fakeConn is the minimal net.Conn the probe needs (it only Close()s).
type fakeConn struct{ net.Conn }

func (fakeConn) Close() error { return nil }

func testProber(resolve func(ctx context.Context, host string) ([]net.IPAddr, error),
	dial func(ctx context.Context, network, addr string) (net.Conn, error)) *DirectProber {
	p := NewDirectProber("canary.example:443", 200*time.Millisecond)
	p.resolve = resolve
	p.dial = dial
	return p
}

func ipAddrs(ips ...string) []net.IPAddr {
	out := make([]net.IPAddr, 0, len(ips))
	for _, s := range ips {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	return out
}

func TestDirectProbe_Alive(t *testing.T) {
	var dialled string
	p := testProber(
		func(ctx context.Context, host string) ([]net.IPAddr, error) {
			if host != "canary.example" {
				t.Fatalf("resolve host = %q, want canary.example (no port)", host)
			}
			return ipAddrs("2001:db8::1", "192.0.2.10"), nil
		},
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialled = addr
			return fakeConn{}, nil
		},
	)
	res := p.Probe(context.Background())
	if !res.Alive() || !res.DNSOK || !res.TCPOK {
		t.Fatalf("Alive: got %+v", res)
	}
	if res.Cause != "" || res.Err != "" {
		t.Fatalf("alive result must carry no cause/err, got %+v", res)
	}
	// IPv4 preferred over the AAAA listed first.
	if dialled != "192.0.2.10:443" {
		t.Fatalf("dialled %q, want 192.0.2.10:443", dialled)
	}
	if res.At.IsZero() {
		t.Fatal("At must be set")
	}
}

func TestDirectProbe_DNSTimeout(t *testing.T) {
	p := testProber(
		func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return nil, &net.DNSError{Err: "i/o timeout", Name: host, IsTimeout: true}
		},
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			t.Fatal("dial must not run when DNS failed")
			return nil, nil
		},
	)
	res := p.Probe(context.Background())
	if res.Alive() || res.DNSOK {
		t.Fatalf("want dead at DNS stage, got %+v", res)
	}
	if res.Cause != DirectCauseDNSTimeout {
		t.Fatalf("Cause = %q, want %q", res.Cause, DirectCauseDNSTimeout)
	}
	if res.Err == "" {
		t.Fatal("Err must carry the underlying error")
	}
}

func TestDirectProbe_DNSEmptyAnswer(t *testing.T) {
	p := testProber(
		func(ctx context.Context, host string) ([]net.IPAddr, error) { return nil, nil },
		nil,
	)
	res := p.Probe(context.Background())
	if res.Cause != DirectCauseDNSError {
		t.Fatalf("Cause = %q, want %q", res.Cause, DirectCauseDNSError)
	}
}

func TestDirectProbe_TCPRefused(t *testing.T) {
	p := testProber(
		func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return ipAddrs("192.0.2.10"), nil
		},
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
		},
	)
	res := p.Probe(context.Background())
	if res.Alive() || !res.DNSOK || res.TCPOK {
		t.Fatalf("want dead at TCP stage with DNSOK, got %+v", res)
	}
	if res.Cause != DirectCauseTCPRefused {
		t.Fatalf("Cause = %q, want %q", res.Cause, DirectCauseTCPRefused)
	}
}

func TestDirectProbe_TCPTimeout(t *testing.T) {
	p := testProber(
		func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return ipAddrs("192.0.2.10"), nil
		},
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, context.DeadlineExceeded
		},
	)
	res := p.Probe(context.Background())
	if res.Cause != DirectCauseTCPTimeout {
		t.Fatalf("Cause = %q, want %q", res.Cause, DirectCauseTCPTimeout)
	}
}

func TestDirectProbe_TCPOtherError(t *testing.T) {
	p := testProber(
		func(ctx context.Context, host string) ([]net.IPAddr, error) {
			return ipAddrs("192.0.2.10"), nil
		},
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			return nil, errors.New("network is unreachable")
		},
	)
	res := p.Probe(context.Background())
	if res.Cause != DirectCauseTCPError {
		t.Fatalf("Cause = %q, want %q", res.Cause, DirectCauseTCPError)
	}
}

func TestDirectProbe_BareHostnameDefaultsPort(t *testing.T) {
	p := NewDirectProber("", 0)
	if p.Host != DefaultDirectHost || p.Timeout != DefaultDirectTimeout {
		t.Fatalf("defaults not applied: %+v", p)
	}
	p = testProber(
		func(ctx context.Context, host string) ([]net.IPAddr, error) {
			if host != "bare.example" {
				t.Fatalf("resolve host = %q, want bare.example", host)
			}
			return ipAddrs("192.0.2.10"), nil
		},
		func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr != "192.0.2.10:443" {
				t.Fatalf("dial addr = %q, want :443 default", addr)
			}
			return fakeConn{}, nil
		},
	)
	p.Host = "bare.example"
	res := p.Probe(context.Background())
	if res.Host != "bare.example:443" {
		t.Fatalf("result Host = %q, want bare.example:443", res.Host)
	}
}

func TestDirectResult_ToEvent(t *testing.T) {
	at := time.Now()
	r := DirectResult{Host: "h:443", DNSOK: true, TCPOK: false, Cause: DirectCauseTCPTimeout, Err: "boom", At: at}
	e := r.ToEvent()
	if e.Host != r.Host || e.DNSOK != r.DNSOK || e.TCPOK != r.TCPOK ||
		e.Cause != r.Cause || e.Err != r.Err || !e.At.Equal(at) {
		t.Fatalf("ToEvent mismatch: %+v vs %+v", e, r)
	}
	if e.Alive() {
		t.Fatal("event Alive() must be false")
	}
	if e.IsZero() {
		t.Fatal("populated event must not be zero")
	}
}
