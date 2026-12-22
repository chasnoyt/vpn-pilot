package probe

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeSocks5 is a minimal SOCKS5 server for the relay probe tests. mode
// "healthy" splices the accepted CONNECT to upstream; mode "broken" replies
// CONNECT-success then drops the connection without forwarding any data — the
// exact "accepts CONNECT but does not relay" shape we want the probe to catch.
func fakeSocks5(t *testing.T, mode, upstream string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeSocks(c, mode, upstream)
		}
	}()
	return ln
}

func serveFakeSocks(c net.Conn, mode, upstream string) {
	defer c.Close()
	greet := make([]byte, 2) // VER, NMETHODS
	if _, err := io.ReadFull(c, greet); err != nil {
		return
	}
	if _, err := io.ReadFull(c, make([]byte, int(greet[1]))); err != nil {
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil { // no-auth
		return
	}
	head := make([]byte, 4) // VER, CMD, RSV, ATYP
	if _, err := io.ReadFull(c, head); err != nil {
		return
	}
	switch head[3] {
	case 0x01:
		io.ReadFull(c, make([]byte, 4))
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return
		}
		io.ReadFull(c, make([]byte, int(l[0])))
	case 0x04:
		io.ReadFull(c, make([]byte, 16))
	}
	io.ReadFull(c, make([]byte, 2)) // port
	// reply: success, BND.ADDR 0.0.0.0:0
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	if mode == "broken" {
		return // accepted CONNECT, but relay nothing
	}
	up, err := net.Dial("tcp", upstream)
	if err != nil {
		return
	}
	defer up.Close()
	go io.Copy(up, c)
	io.Copy(c, up)
}

func TestProxyRelay_DistinguishesDeadRelayFromHealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent) // 204
	}))
	defer srv.Close()
	upstream := strings.TrimPrefix(srv.URL, "http://") // 127.0.0.1:<port>

	origT, origH, origP := relayProbeTarget, relayProbeHost, relayProbePath
	relayProbeTarget, relayProbeHost, relayProbePath = upstream, "localhost", "/"
	defer func() { relayProbeTarget, relayProbeHost, relayProbePath = origT, origH, origP }()

	t.Run("healthy relay passes", func(t *testing.T) {
		ln := fakeSocks5(t, "healthy", upstream)
		defer ln.Close()
		if err := proxyRelay(context.Background(), ln.Addr().String(), 3*time.Second); err != nil {
			t.Fatalf("healthy relay should pass, got %v", err)
		}
	})

	t.Run("accepts CONNECT but does not relay", func(t *testing.T) {
		ln := fakeSocks5(t, "broken", upstream)
		defer ln.Close()
		// Control plane is up: a bare CONNECT still succeeds (the blind spot).
		if err := proxyConnect(context.Background(), ln.Addr().String(), relayProbeTarget, 3*time.Second); err != nil {
			t.Fatalf("CONNECT should succeed against a non-relaying proxy, got %v", err)
		}
		// Data plane is dead: the relay probe must catch it.
		if err := proxyRelay(context.Background(), ln.Addr().String(), 3*time.Second); err == nil {
			t.Fatal("relay probe should fail when the proxy accepts CONNECT but forwards no data")
		}
	})
}
