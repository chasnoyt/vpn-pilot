package winnet

import (
	"errors"
	"net/netip"
	"testing"
)

func ap(t *testing.T, s string) netip.AddrPort {
	t.Helper()
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return a
}

// The row is what the OS matches a connection against, so the conversion is
// checked against hand-computed values rather than against itself: 127.0.0.1
// is 0x0100007F in inet_addr() layout, and port 3167 (0x0C5F) travels as
// 0x5F0C once byte-swapped.
func TestTCPRowFields_MatchTheWireLayout(t *testing.T) {
	la, lp, ra, rp, err := tcpRowFields(ap(t, "127.0.0.1:57040"), ap(t, "127.0.0.1:3167"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if la != 0x0100007F || ra != 0x0100007F {
		t.Errorf("addresses = %#x / %#x, want 0x0100007F twice", la, ra)
	}
	if want := uint32(0x5F0C); rp != want {
		t.Errorf("remote port = %#x, want %#x", rp, want)
	}
	if want := uint32(0xD0DE); lp != want { // 57040 = 0xDED0 -> 0xD0DE
		t.Errorf("local port = %#x, want %#x", lp, want)
	}
}

// A different address must not produce the same row: a conversion that ignored
// octet order would pass the loopback case above and still delete the wrong
// connection.
func TestTCPRowFields_OctetOrderIsNotSymmetric(t *testing.T) {
	la, _, _, _, err := tcpRowFields(ap(t, "10.0.0.1:1"), ap(t, "127.0.0.1:2"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if want := uint32(0x0100000A); la != want {
		t.Errorf("10.0.0.1 = %#x, want %#x", la, want)
	}
}

// The TCP table can hand back an IPv4 socket in mapped form; refusing it would
// make closability depend on the spelling rather than on the connection.
func TestTCPRowFields_AcceptsMappedIPv4(t *testing.T) {
	mapped := netip.AddrPortFrom(netip.MustParseAddr("::ffff:127.0.0.1"), 3167)
	la, _, _, _, err := tcpRowFields(mapped, ap(t, "127.0.0.1:3167"))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if la != 0x0100007F {
		t.Errorf("mapped IPv4 = %#x, want 0x0100007F", la)
	}
}

// Real IPv6 has no SetTcpEntry counterpart. The caller must learn that from a
// typed error, because "could not close" and "must not retry" are different
// decisions upstream.
func TestTCPRowFields_RejectsIPv6(t *testing.T) {
	_, _, _, _, err := tcpRowFields(ap(t, "[::1]:57040"), ap(t, "[::1]:3167"))
	if !errors.Is(err, ErrCloseUnsupported) {
		t.Fatalf("err = %v, want ErrCloseUnsupported", err)
	}
}
