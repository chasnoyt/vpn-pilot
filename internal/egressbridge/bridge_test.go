package egressbridge

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
)

// mockConnectUpstreamOn binds a tiny HTTP-CONNECT server on addr: it reads the
// CONNECT request, replies 200, then echoes everything (standing in for
// sing-box's HTTP inbound + the final target). Returns a stop func.
func mockConnectUpstreamOn(t *testing.T, addr string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("mock upstream listen %s: %v", addr, err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				br := bufio.NewReader(c)
				// Drain the CONNECT request line + headers.
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						c.Close()
						return
					}
					if line == "\r\n" || line == "\n" {
						break
					}
				}
				if _, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
					c.Close()
					return
				}
				// Echo the tunnelled payload (br may hold buffered bytes).
				io.Copy(c, br)
				c.Close()
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

func mockConnectUpstream(t *testing.T) (string, func()) {
	return mockConnectUpstreamOn(t, "127.0.0.1:0")
}

// freeAddr reserves and releases an ephemeral port, returning its address so a
// test can decide when (or whether) to bind it.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// startBridge serves a bridge on an ephemeral port and returns its address.
func startBridge(t *testing.T, opts Options) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go serve(ctx, ln, opts, zerolog.Nop(), events.NewBus())
	return ln.Addr().String()
}

// connectViaBridge dials the bridge and performs the client-side CONNECT,
// returning the conn + a reader positioned at the tunnel body and the response.
func connectViaBridge(t *testing.T, bridgeAddr, target string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	c, err := net.DialTimeout("tcp", bridgeAddr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		c.Close()
		t.Fatalf("read CONNECT response: %v", err)
	}
	return c, br, resp
}

func TestBridge_ProxiesThroughUpstream(t *testing.T) {
	up, stop := mockConnectUpstream(t)
	defer stop()
	bridgeAddr := startBridge(t, Options{Upstream: up, HoldTimeout: 2 * time.Second})

	c, br, resp := connectViaBridge(t, bridgeAddr, "example.com:80")
	defer c.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", resp.StatusCode)
	}
	if _, err := c.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != "ping" {
		t.Fatalf("echo = %q, want ping", got)
	}
}

// TestBridge_HoldsThroughLateUpstream pins readiness-hold-through: the upstream
// is unavailable when the CONNECT arrives but comes up within HoldTimeout, and
// the bridge rides it out instead of failing.
func TestBridge_HoldsThroughLateUpstream(t *testing.T) {
	upAddr := freeAddr(t)
	bridgeAddr := startBridge(t, Options{Upstream: upAddr, HoldTimeout: 3 * time.Second})

	// Bring the upstream up shortly after the CONNECT begins holding.
	var stop func()
	go func() {
		time.Sleep(400 * time.Millisecond)
		_, stop = mockConnectUpstreamOn(t, upAddr)
	}()
	t.Cleanup(func() {
		if stop != nil {
			stop()
		}
	})

	c, br, resp := connectViaBridge(t, bridgeAddr, "example.com:80")
	defer c.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200 (should have ridden out the late upstream)", resp.StatusCode)
	}
	if _, err := c.Write([]byte("pong")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != "pong" {
		t.Fatalf("echo = %q, want pong", got)
	}
}

// TestBridge_FailsClosedWhenUpstreamDown pins the no-leak guarantee: with no
// reachable upstream and no fallback, the CONNECT returns a clean error within
// roughly HoldTimeout instead of hanging or leaking direct.
func TestBridge_FailsClosedWhenUpstreamDown(t *testing.T) {
	downAddr := freeAddr(t) // reserved then closed -> connections refused
	hold := 400 * time.Millisecond
	bridgeAddr := startBridge(t, Options{Upstream: downAddr, HoldTimeout: hold})

	start := time.Now()
	c, _, resp := connectViaBridge(t, bridgeAddr, "example.com:80")
	defer c.Close()
	elapsed := time.Since(start)

	if resp.StatusCode == http.StatusOK {
		t.Fatal("CONNECT succeeded with no upstream — must fail closed")
	}
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", resp.StatusCode)
	}
	if elapsed < hold {
		t.Fatalf("returned in %s, expected to hold ~%s first", elapsed, hold)
	}
	if elapsed > hold+3*time.Second {
		t.Fatalf("took %s — looks like it hung past HoldTimeout", elapsed)
	}
}

// TestBridge_FallbackWhenUpstreamDown pins opt-in fail-open: with no upstream
// but a SOCKS5 fallback configured, the CONNECT succeeds through the fallback.
func TestBridge_FallbackWhenUpstreamDown(t *testing.T) {
	socks, stop := mockSOCKS5Echo(t)
	defer stop()
	downAddr := freeAddr(t)
	bridgeAddr := startBridge(t, Options{Upstream: downAddr, Fallback: socks, HoldTimeout: 300 * time.Millisecond})

	c, br, resp := connectViaBridge(t, bridgeAddr, "example.com:80")
	defer c.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200 via fallback", resp.StatusCode)
	}
	if _, err := c.Write([]byte("fall")); err != nil {
		t.Fatalf("write: %v", err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(got) != "fall" {
		t.Fatalf("echo = %q, want fall", got)
	}
}

func TestFallbackRejectsInvalidDestinationPorts(t *testing.T) {
	addr, stop := mockSOCKS5Echo(t)
	defer stop()
	b := bridge{opts: Options{Fallback: addr}}
	for _, target := range []string{"app.example:65537", "app.example:-1", "app.example:0"} {
		if conn, err := b.dialFallback(t.Context(), target); err == nil {
			conn.Close()
			t.Errorf("SOCKS fallback accepted %s", target)
		}
	}
}

func TestBridge_RejectsNonConnect(t *testing.T) {
	bridgeAddr := startBridge(t, Options{Upstream: "127.0.0.1:1", HoldTimeout: time.Second})
	c, err := net.DialTimeout("tcp", bridgeAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501 for non-CONNECT", resp.StatusCode)
	}
}

// mockSOCKS5Echo binds a minimal SOCKS5 server (no-auth, CONNECT) that echoes
// the tunnelled payload. Enough to exercise the bridge's fallback handshake.
func mockSOCKS5Echo(t *testing.T) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Greeting: VER NMETHODS METHODS...
				hdr := make([]byte, 2)
				if _, err := io.ReadFull(c, hdr); err != nil {
					return
				}
				if _, err := io.ReadFull(c, make([]byte, int(hdr[1]))); err != nil {
					return
				}
				c.Write([]byte{0x05, 0x00}) // no-auth
				// Request: VER CMD RSV ATYP ...
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				switch req[3] {
				case 0x01:
					io.ReadFull(c, make([]byte, 4+2))
				case 0x03:
					l := make([]byte, 1)
					io.ReadFull(c, l)
					io.ReadFull(c, make([]byte, int(l[0])+2))
				case 0x04:
					io.ReadFull(c, make([]byte, 16+2))
				}
				// Reply: success, BND.ADDR = 0.0.0.0:0.
				c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				io.Copy(c, c) // echo
			}(c)
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

// B120.b: the bridge has no authentication, so the CIDR scope IS the access
// decision the moment it is reachable from anywhere but loopback.
func TestPeerAllowed_ScopeIsTheAccessDecision(t *testing.T) {
	cases := []struct {
		name  string
		allow []string
		peer  string
		want  bool
	}{
		{"loopback always allowed without scope", nil, "127.0.0.1:51515", true},
		{"loopback v6 always allowed", nil, "[::1]:51515", true},
		{"foreign peer denied without scope", nil, "10.1.2.3:4444", false},
		{"peer inside scope allowed", []string{"172.24.160.0/20"}, "172.24.160.9:4444", true},
		{"peer outside scope denied", []string{"172.24.160.0/20"}, "10.1.2.3:4444", false},
		{"neighbouring subnet denied", []string{"172.24.160.0/20"}, "172.24.176.1:4444", false},
		{"malformed scope entry does not widen access", []string{"not-a-cidr"}, "10.1.2.3:4444", false},
		{"unparsable peer denied", []string{"0.0.0.0/0"}, "garbage", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &bridge{allow: parseAllowFrom(tc.allow)}
			if got := b.peerAllowed(tc.peer); got != tc.want {
				t.Fatalf("peerAllowed(%q) with allow=%v = %v, want %v", tc.peer, tc.allow, got, tc.want)
			}
		})
	}
}

// The scope has to be enforced on the request path, not just in a predicate:
// an out-of-scope peer must be refused before the bridge dials anything.
func TestServeHTTP_RefusesOutOfScopePeerBeforeDialing(t *testing.T) {
	b := &bridge{
		opts:  Options{Upstream: "127.0.0.1:1"}, // dialing this would fail loudly
		allow: parseAllowFrom([]string{"172.24.160.0/20"}),
	}
	req := httptest.NewRequest(http.MethodConnect, "example.com:443", nil)
	req.Host = "example.com:443"
	req.RemoteAddr = "10.1.2.3:4444"
	rec := httptest.NewRecorder()

	b.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d for a peer outside egress_bridge.allow_from", rec.Code, http.StatusForbidden)
	}
}

func TestServeHTTP_AllowsPeerInsideScope(t *testing.T) {
	b := &bridge{
		opts:  Options{Upstream: "127.0.0.1:1"},
		allow: parseAllowFrom([]string{"172.24.160.0/20"}),
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.com/", nil)
	req.RemoteAddr = "172.24.160.9:4444"
	rec := httptest.NewRecorder()

	b.ServeHTTP(rec, req)

	// In scope, so it gets past the gate and is refused for the real reason:
	// this front never terminates TLS for an absolute https:// URL.
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d, want %d (in-scope peer must reach the method check)", rec.Code, http.StatusNotImplemented)
	}
}

// mockConnectOrigin is a CONNECT upstream whose tunnel ends in an HTTP origin:
// it records the CONNECT target, then answers each tunnelled request with a
// body describing what arrived (request line, Host, leaked proxy headers).
func mockConnectOrigin(t *testing.T) (addr string, targets <-chan string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ch := make(chan string, 16)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				connect, err := http.ReadRequest(br)
				if err != nil || connect.Method != http.MethodConnect {
					return
				}
				ch <- connect.Host
				if _, err := c.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
					return
				}
				for {
					req, err := http.ReadRequest(br)
					if err != nil {
						return
					}
					body, _ := io.ReadAll(req.Body)
					desc := fmt.Sprintf("%s %s host=%s proxy-conn=%q xff=%q body=%s",
						req.Method, req.RequestURI, req.Host,
						req.Header.Get("Proxy-Connection"), req.Header.Get("X-Forwarded-For"), body)
					fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(desc), desc)
				}
			}(c)
		}
	}()
	return ln.Addr().String(), ch, func() { ln.Close() }
}

func sendRaw(t *testing.T, bridgeAddr, raw, method string) *http.Response {
	t.Helper()
	c, err := net.DialTimeout("tcp", bridgeAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, raw); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: method})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	return resp
}

// HTTP_PROXY is inherited by every process of the user, so the front must
// serve a plain http:// fetch too — through the same sing-box tunnel, with the
// proxy-only headers gone and nothing added that names the consumer.
func TestBridge_ForwardsPlainHTTPThroughTunnel(t *testing.T) {
	up, targets, stop := mockConnectOrigin(t)
	defer stop()
	bridgeAddr := startBridge(t, Options{Upstream: up, HoldTimeout: 2 * time.Second})

	resp := sendRaw(t, bridgeAddr,
		"POST http://origin.test/path?q=1 HTTP/1.1\r\nHost: origin.test\r\nProxy-Connection: keep-alive\r\n"+
			"Content-Length: 4\r\n\r\nping", http.MethodPost)
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200; body=%s", resp.StatusCode, body)
	}
	want := `POST /path?q=1 host=origin.test proxy-conn="" xff="" body=ping`
	if string(body) != want {
		t.Fatalf("origin saw %q, want %q", body, want)
	}
	select {
	case got := <-targets:
		if got != "origin.test:80" {
			t.Fatalf("tunnel target = %q, want origin.test:80", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no CONNECT reached the upstream")
	}
}

func TestBridge_PlainHTTPFailsClosedWhenUpstreamDown(t *testing.T) {
	bridgeAddr := startBridge(t, Options{Upstream: freeAddr(t), HoldTimeout: 300 * time.Millisecond})
	resp := sendRaw(t, bridgeAddr, "GET http://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\r\n", http.MethodGet)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (no upstream, no leak)", resp.StatusCode)
	}
}

func TestBridge_RejectsAbsoluteHTTPS(t *testing.T) {
	bridgeAddr := startBridge(t, Options{Upstream: "127.0.0.1:1", HoldTimeout: time.Second})
	resp := sendRaw(t, bridgeAddr, "GET https://origin.test/ HTTP/1.1\r\nHost: origin.test\r\n\r\n", http.MethodGet)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status = %d, want 501 — the front does not terminate TLS", resp.StatusCode)
	}
}
