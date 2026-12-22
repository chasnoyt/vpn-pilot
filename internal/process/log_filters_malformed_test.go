package process

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

func TestParseMalformedInbound_SOCKS5(t *testing.T) {
	// Real sing-box line: ANSI SGR prefix + Go-%q byte dump of a SOCKS5 request
	// (\x05...) sent by RustDesk to the http-bridge :18080. ESC bytes via \x1b in
	// a normal string; the \x05 payload stays literal via a raw string.
	msg := "\x1b[31mERROR\x1b[0m[29302] [\x1b[38;5;105m1337125977\x1b[0m 1.56s] " +
		`inbound/http[http-bridge]: process connection from 127.0.0.1:51062: read http request: malformed HTTP request "\x05\x01\x00\x01\x7f\x00\x00\x01\x00P"`

	proto, tag, peer, label, ok := parseMalformedInbound(events.SrcSingBox, msg)
	if !ok {
		t.Fatal("expected the malformed-inbound line to match")
	}
	if proto != "http" || tag != "http-bridge" || peer != "127.0.0.1:51062" {
		t.Errorf("proto=%q tag=%q peer=%q; want http / http-bridge / 127.0.0.1:51062", proto, tag, peer)
	}
	if !strings.Contains(label, "SOCKS5") {
		t.Errorf("label=%q; want a SOCKS5 label (bytes decoded + fingerprinted)", label)
	}

	out := malformedInboundMessage(proto, tag, peer, label)
	for _, want := range []string{"http-bridge", "SOCKS5", "127.0.0.1:51062", "socks/mixed"} {
		if !strings.Contains(out, want) {
			t.Errorf("reworded message %q missing %q", out, want)
		}
	}
	if strings.Contains(out, `\x05`) {
		t.Errorf("reworded message still contains the raw escaped dump: %q", out)
	}
}

func TestMalformedInbound_HandshakeTally(t *testing.T) {
	f := newMalformedInboundLogFilter(nil)
	t0 := time.Date(2026, 6, 28, 10, 0, 0, 0, time.UTC)

	// Peer A knocks twice from DIFFERENT ephemeral source ports -> must collapse
	// to one host with count=2. Peer B knocks once.
	f.recordHandshake("http", "http-bridge", "203.0.113.7:51062", "SOCKS5 client greeting", t0)
	f.recordHandshake("http", "http-bridge", "203.0.113.7:51070", "SOCKS5 request (CONNECT)", t0.Add(2*time.Second))
	f.recordHandshake("http", "http-bridge", "198.51.100.4:4000", "SOCKS5 client greeting", t0.Add(3*time.Second))

	snap := f.handshakeSnapshot(t0.Add(4 * time.Second))
	byPeer := map[string]events.ProxyHandshakeStat{}
	for _, s := range snap {
		byPeer[s.Peer] = s
	}
	if len(byPeer) != 2 {
		t.Fatalf("want 2 distinct peers (host-keyed), got %d: %+v", len(byPeer), snap)
	}
	a := byPeer["203.0.113.7"]
	if a.Count != 2 {
		t.Errorf("peer A count = %d, want 2 (two ports collapsed to host)", a.Count)
	}
	if !a.First.Equal(t0) || !a.Last.Equal(t0.Add(2*time.Second)) {
		t.Errorf("peer A window first=%v last=%v; want %v..%v", a.First, a.Last, t0, t0.Add(2*time.Second))
	}
	if a.Label != "SOCKS5 request (CONNECT)" {
		t.Errorf("peer A label = %q, want the latest label", a.Label)
	}
	if byPeer["198.51.100.4"].Count != 1 {
		t.Errorf("peer B count = %d, want 1", byPeer["198.51.100.4"].Count)
	}

	// After the window, sources age out.
	if got := f.handshakeSnapshot(t0.Add(proxyHandshakeWindow + time.Minute)); len(got) != 0 {
		t.Errorf("expected all sources pruned after window, got %+v", got)
	}
}

func TestMalformedInbound_ResolvesConnectorProcess(t *testing.T) {
	// Stub resolver: only the "live" source port 51062 maps to a process; an
	// earlier knock from a different port races the closed socket and returns
	// nothing. Both knocks are loopback -> one host row; the later resolution
	// must stick.
	resolve := func(sourcePort, _ int) (string, int) {
		if sourcePort == 51062 {
			return "RustDesk.exe", 4242
		}
		return "", 0
	}
	f := newMalformedInboundLogFilter(resolve)
	t0 := time.Date(2026, 6, 28, 10, 0, 0, 0, time.UTC)

	f.recordHandshake("http", "http-bridge", "127.0.0.1:50000", "SOCKS5 client greeting", t0)
	f.recordHandshake("http", "http-bridge", "127.0.0.1:51062", "SOCKS5 client greeting", t0.Add(time.Second))

	snap := f.handshakeSnapshot(t0.Add(2 * time.Second))
	if len(snap) != 1 {
		t.Fatalf("want 1 host row, got %d: %+v", len(snap), snap)
	}
	if snap[0].Process != "RustDesk.exe" || snap[0].PID != 4242 {
		t.Errorf("process=%q pid=%d; want RustDesk.exe/4242 (resolved on the later knock)", snap[0].Process, snap[0].PID)
	}
}

func TestParseMalformedInbound_NonMatch(t *testing.T) {
	if _, _, _, _, ok := parseMalformedInbound(events.SrcSingBox, "ERROR some unrelated sing-box line"); ok {
		t.Error("unrelated line should not match")
	}
	if _, _, _, _, ok := parseMalformedInbound(events.SrcSupervisor,
		`inbound/http[http-bridge]: process connection from 1.2.3.4:5: read http request: malformed HTTP request "\x05"`); ok {
		t.Error("non-singbox source should not match")
	}
}
