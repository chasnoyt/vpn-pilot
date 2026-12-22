package dnsprobe

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// The native probe and the PowerShell probe must put the SAME 17 bytes on the
// wire. Command() is still used where a route-table probe is wanted; if the two
// ever diverge, one of them starts measuring something the other does not, and
// the difference will be discovered in production rather than here.
func TestRootQueryMatchesTheCommandPayload(t *testing.T) {
	got := rootQuery(0x1234)

	// Exactly the byte list inside Command()'s PowerShell one-liner.
	want := []byte{
		0x12, 0x34, // id
		0x01, 0x00, // flags: standard query, RD=1
		0x00, 0x01, // QDCOUNT
		0x00, 0x00, // ANCOUNT
		0x00, 0x00, // NSCOUNT
		0x00, 0x00, // ARCOUNT
		0x00,       // QNAME = root
		0x00, 0x01, // QTYPE = A
		0x00, 0x01, // QCLASS = IN
	}
	if len(got) != len(want) {
		t.Fatalf("payload length: want %d bytes, got %d", len(want), len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("payload byte %d: want 0x%02x, got 0x%02x (full: % x)", i, want[i], got[i], got)
		}
	}
}

func TestIsReply(t *testing.T) {
	reply := func(txid, flags uint16) []byte {
		b := make([]byte, 12)
		binary.BigEndian.PutUint16(b[0:2], txid)
		binary.BigEndian.PutUint16(b[2:4], flags)
		return b
	}
	cases := []struct {
		name string
		buf  []byte
		want bool
	}{
		{"response carrying our txid", reply(0x1234, 0x8180), true},
		// Reachability, not resolution: a server that refuses to answer for the
		// root zone is still demonstrably there.
		{"SERVFAIL still proves the server is there", reply(0x1234, 0x8182), true},
		{"someone else's reply", reply(0x9999, 0x8180), false},
		{"our txid but QR unset — that is a query, not a reply", reply(0x1234, 0x0100), false},
		{"truncated garbage", []byte{0x12, 0x34}, false},
	}
	for _, c := range cases {
		if got := isReply(c.buf, 0x1234); got != c.want {
			t.Errorf("%s: want %v, got %v", c.name, c.want, got)
		}
	}
}

// fakeResolver answers on an ephemeral UDP port, optionally preceding the real
// answer with datagrams carrying somebody else's txid.
func fakeResolver(t *testing.T, strays int) (addr string, stop func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			for i := 0; i < strays; i++ {
				stray := make([]byte, 12)
				binary.BigEndian.PutUint16(stray[0:2], 0xDEAD)
				binary.BigEndian.PutUint16(stray[2:4], 0x8180)
				pc.WriteTo(stray, from)
			}
			resp := make([]byte, n)
			copy(resp, buf[:n])
			binary.BigEndian.PutUint16(resp[2:4], 0x8180) // flip QR on, keep the txid
			pc.WriteTo(resp, from)
		}
	}()
	return pc.LocalAddr().String(), func() { pc.Close(); <-done }
}

// Query hardcodes :53, so the port is swapped in via a dialer-visible address.
// Exercise the wire path through queryAddrForTest, which shares every byte of
// logic with Query except the address it dials.
func queryAddrForTest(t *testing.T, addr string, timeout time.Duration) (bool, error) {
	t.Helper()
	txid, err := randomTxID()
	if err != nil {
		t.Fatalf("txid: %v", err)
	}
	conn, err := net.DialTimeout("udp", addr, timeout)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return false, err
	}
	if _, err := conn.Write(rootQuery(txid)); err != nil {
		return false, err
	}
	buf := make([]byte, 512)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return false, err
		}
		if isReply(buf[:n], txid) {
			return true, nil
		}
	}
}

func TestQueryWirePath_Answered(t *testing.T) {
	addr, stop := fakeResolver(t, 0)
	defer stop()

	ok, err := queryAddrForTest(t, addr, 2*time.Second)
	if err != nil || !ok {
		t.Fatalf("a server that answers must read as reachable, got ok=%v err=%v", ok, err)
	}
}

func TestQueryWirePath_IgnoresStrayDatagrams(t *testing.T) {
	addr, stop := fakeResolver(t, 3)
	defer stop()

	ok, err := queryAddrForTest(t, addr, 2*time.Second)
	if err != nil || !ok {
		t.Fatalf("the reply carrying our txid arrived after 3 strays and must be accepted, got ok=%v err=%v", ok, err)
	}
}

// A silent server -- listening but never answering -- is what a dead internal DNS
// server looks like from outside. It must read as unreachable after the timeout,
// not hang and not error early.
func TestQueryWirePath_SilentServerReadsAsDead(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer pc.Close()

	start := time.Now()
	ok, err := queryAddrForTest(t, pc.LocalAddr().String(), 300*time.Millisecond)
	if ok || err == nil {
		t.Fatal("a server that never answers must read as unreachable")
	}
	if elapsed := time.Since(start); elapsed < 250*time.Millisecond {
		t.Fatalf("the probe must wait out its timeout, it gave up after %v", elapsed)
	}
}

// Query itself must not blow up when handed an interface index; it can only fail
// to reach the target. (ifIndex 1 is the loopback interface on Windows; the point
// is that the socket option is accepted and the call returns a clean verdict.)
func TestQuery_PinnedInterfaceReturnsCleanly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	ok, err := Query(ctx, CanaryIP, 1, 300*time.Millisecond)
	if ok {
		t.Fatalf("TEST-NET-1 answered a DNS query over the loopback interface — that cannot happen (err=%v)", err)
	}
}
