package dnsprobe

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net"
	"syscall"
	"time"
)

// Query sends a minimal RFC 1035 DNS query over UDP:53 to ip and reports whether
// a well-formed reply carrying our transaction id came back within timeout.
//
// ifIndex pins the outgoing interface (IP_UNICAST_IF on Windows). That is the
// whole point of this function and the reason it exists next to Command:
//
//	Left to the routing table, a UDP:53 packet from this host goes into
//	sing-box's TUN, where route rule "inbound=tun-in + port 53" hijacks it and
//	sing-box answers it itself — for every destination, including addresses that
//	cannot host a DNS server (B112). Pinning the interface sends the packet out
//	through the adapter under test instead, so what comes back (or does not) is
//	the real server's doing.
//
// It also sharpens the question being asked. "Is this DNS server reachable by
// some path?" is not what tunnelhealth wants to know; "is it reachable THROUGH
// this client's adapter?" is, and that is what a pinned probe measures.
//
// ifIndex == 0 leaves the routing table in charge (and therefore leaves the
// probe hijackable) — only for callers that genuinely mean "by any path".
//
// Native Go on purpose: the PowerShell shell-out cannot set a socket option, and
// a probe issued by a spawned powershell.exe could not be exempted by process
// name either.
func Query(ctx context.Context, ip string, ifIndex uint32, timeout time.Duration) (bool, error) {
	txid, err := randomTxID()
	if err != nil {
		return false, err
	}

	dialer := net.Dialer{
		Timeout: timeout,
		Control: func(_, _ string, c syscall.RawConn) error {
			if ifIndex == 0 {
				return nil
			}
			var soErr error
			if err := c.Control(func(fd uintptr) { soErr = setUnicastIF(fd, ifIndex) }); err != nil {
				return err
			}
			return soErr
		},
	}

	conn, err := dialer.DialContext(ctx, "udp4", net.JoinHostPort(ip, "53"))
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
			return false, err // timeout, ICMP port-unreachable, dead adapter
		}
		// Ignore stray datagrams (a late reply to somebody else's query) and keep
		// reading until the deadline: only a reply carrying OUR txid counts.
		if isReply(buf[:n], txid) {
			return true, nil
		}
	}
}

// rootQuery builds the same 17-byte message Command() sends from PowerShell:
// header + one question for the root label, QTYPE=A, QCLASS=IN.
//
// The QNAME is deliberately the root ".": we are testing whether the server is
// there, not whether it can resolve anything. Any well-formed reply — including
// SERVFAIL or REFUSED — proves reachability, which is the only claim being made.
func rootQuery(txid uint16) []byte {
	msg := make([]byte, 17)
	binary.BigEndian.PutUint16(msg[0:2], txid)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // standard query, recursion desired
	binary.BigEndian.PutUint16(msg[4:6], 1)      // QDCOUNT
	msg[12] = 0                                  // QNAME = root
	binary.BigEndian.PutUint16(msg[13:15], 1)    // QTYPE  = A
	binary.BigEndian.PutUint16(msg[15:17], 1)    // QCLASS = IN
	return msg
}

// isReply reports whether buf is a response to the query with this txid.
//
// The rcode is ignored on purpose (see rootQuery). The txid check is not
// decoration: without it, the "reply" that arrives could be anybody's.
func isReply(buf []byte, txid uint16) bool {
	if len(buf) < 12 {
		return false
	}
	if binary.BigEndian.Uint16(buf[0:2]) != txid {
		return false
	}
	const qrBit = 0x80 // high bit of the flags byte: 1 = response
	return buf[2]&qrBit != 0
}

func randomTxID() (uint16, error) {
	var b [2]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b[:]), nil
}
