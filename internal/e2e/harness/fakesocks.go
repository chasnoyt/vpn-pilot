//go:build (e2e_route_policy || e2e_full) && windows

package harness

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// FakeOutbound stands in for a real upstream client (Karing, v2rayN, etc.)
// when sbgen wires `type: proxy` clients into sing-box outbounds. It listens
// as a SOCKS5 server, completes a NO-AUTH CONNECT handshake, records the
// requested host:port, then writes a "TAG=<name>\n" magic line back to the
// caller. sing-box transparently pipes those bytes to the test client, which
// makes the tag the **primary attribution signal**: if the test reads
// "TAG=fake-karing\n" through sing-box's SOCKS inbound, it has direct
// evidence that the request flowed through the fake-karing outbound.
//
// The fake does not proxy bytes anywhere — it is purely an attribution
// oracle, not a working proxy.
type FakeOutbound struct {
	Tag      string
	Port     int
	HoldOpen time.Duration

	listener net.Listener
	accepted atomic.Int64
	mu       sync.Mutex
	history  []FakeConnect
}

// FakeConnect is one upstream CONNECT seen by the fake, in arrival order.
type FakeConnect struct {
	Host string
	Port uint16
	At   time.Time
}

// StartFakeSOCKS binds 127.0.0.1:port and serves SOCKS5 with the given tag.
// HoldOpen controls how long the fake keeps the conn alive after writing the
// magic line — long enough that a test can fetch clash-api /connections
// before sing-box reaps the conn from its in-memory buffer.
//
// Cleanup is registered on t so a panicked test does not leak the listener.
func StartFakeSOCKS(t *testing.T, tag string, port int, holdOpen time.Duration) *FakeOutbound {
	t.Helper()
	if tag == "" {
		t.Fatalf("StartFakeSOCKS: empty tag")
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("FakeOutbound %q listen %s: %v", tag, addr, err)
	}
	f := &FakeOutbound{
		Tag:      tag,
		Port:     port,
		HoldOpen: holdOpen,
		listener: l,
	}
	go f.serveLoop()
	t.Cleanup(func() { _ = l.Close() })
	return f
}

// History returns a copy of every CONNECT this fake has handled.
func (f *FakeOutbound) History() []FakeConnect {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]FakeConnect, len(f.history))
	copy(out, f.history)
	return out
}

// AcceptedCount returns the number of TCP connections the fake has accepted,
// regardless of whether the SOCKS handshake completed.
func (f *FakeOutbound) AcceptedCount() int64 { return f.accepted.Load() }

func (f *FakeOutbound) magicLine() string { return "TAG=" + f.Tag + "\n" }

func (f *FakeOutbound) serveLoop() {
	for {
		conn, err := f.listener.Accept()
		if err != nil {
			return
		}
		f.accepted.Add(1)
		go f.handle(conn)
	}
}

func (f *FakeOutbound) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	host, port, err := socksServerHandshake(conn)
	if err != nil {
		return
	}
	f.mu.Lock()
	f.history = append(f.history, FakeConnect{Host: host, Port: port, At: time.Now()})
	f.mu.Unlock()
	if _, err := conn.Write([]byte(f.magicLine())); err != nil {
		return
	}
	if f.HoldOpen <= 0 {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(f.HoldOpen))
	buf := make([]byte, 256)
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

// TagListener stands in for the literal `direct` outbound in routing tests.
// Unlike FakeOutbound it speaks no SOCKS — it is a destination, not a proxy
// — so when sing-box's `direct` outbound dials 127.0.0.1:Port it gets the
// magic line straight from the listener's first write.
type TagListener struct {
	Tag      string
	Port     int
	HoldOpen time.Duration

	listener net.Listener
	accepted atomic.Int64
}

// StartTagListener binds 127.0.0.1:port and writes "TAG=<tag>\n" on every
// accepted connection, then optionally holds the conn open so clash-api has
// time to record it. Used to attribute requests routed via the `direct`
// outbound — there is no SOCKS hop, so the only place to inject a tag is
// the destination itself.
func StartTagListener(t *testing.T, tag string, port int, holdOpen time.Duration) *TagListener {
	t.Helper()
	if tag == "" {
		t.Fatalf("StartTagListener: empty tag")
	}
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("TagListener %q listen %s: %v", tag, addr, err)
	}
	tl := &TagListener{Tag: tag, Port: port, HoldOpen: holdOpen, listener: l}
	go tl.serveLoop()
	t.Cleanup(func() { _ = l.Close() })
	return tl
}

// AcceptedCount returns the number of TCP connections seen by the listener.
func (tl *TagListener) AcceptedCount() int64 { return tl.accepted.Load() }

func (tl *TagListener) serveLoop() {
	for {
		conn, err := tl.listener.Accept()
		if err != nil {
			return
		}
		tl.accepted.Add(1)
		go tl.handle(conn)
	}
}

func (tl *TagListener) handle(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("TAG=" + tl.Tag + "\n")); err != nil {
		return
	}
	if tl.HoldOpen <= 0 {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(tl.HoldOpen))
	buf := make([]byte, 256)
	for {
		if _, err := conn.Read(buf); err != nil {
			return
		}
	}
}

// socksServerHandshake performs a minimal SOCKS5 (RFC 1928) NO-AUTH CONNECT
// handshake. Returns the requested host (DOMAIN unwrapped or IP literal) and
// port. Any protocol-level error returns immediately — the fake does not
// reply with a SOCKS error code, the conn just closes. sing-box treats that
// as the upstream rejecting the connection, which surfaces in clash-api.
func socksServerHandshake(conn net.Conn) (string, uint16, error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", 0, err
	}
	if head[0] != 0x05 {
		return "", 0, fmt.Errorf("unsupported SOCKS version %d", head[0])
	}
	methods := make([]byte, head[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return "", 0, err
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return "", 0, err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return "", 0, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x01 {
		return "", 0, errors.New("expected SOCKS5 CONNECT")
	}
	var host string
	switch hdr[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return "", 0, err
		}
		b := make([]byte, l[0])
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, err
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(conn, b); err != nil {
			return "", 0, err
		}
		host = net.IP(b).String()
	default:
		return "", 0, fmt.Errorf("unsupported ATYP %d", hdr[3])
	}
	portB := make([]byte, 2)
	if _, err := io.ReadFull(conn, portB); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(portB)
	reply := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := conn.Write(reply); err != nil {
		return "", 0, err
	}
	return host, port, nil
}
