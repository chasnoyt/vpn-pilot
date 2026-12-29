package dnsprobe

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
)

const (
	typeA   = 1
	classIN = 1
)

// ErrNoAddress is a well-formed positive reply that carries no A record.
var ErrNoAddress = errors.New("the answer has no IPv4 address")

// LookupA asks the DNS server at `server` ("ip:port") for the A records of
// name over UDP and returns them in answer order.
//
// It deliberately does not use net.Resolver: on Windows the Go resolver reads
// the hosts file before it sends anything, so a caller that wants to know
// whether DNS itself answers for a name pinned in hosts would be told "yes" by
// the pin. A negative reply (NXDOMAIN, SERVFAIL, ...) is an error that names
// the rcode; silence is the socket's timeout error.
func LookupA(ctx context.Context, server, name string, timeout time.Duration) ([]netip.Addr, error) {
	txid, err := randomTxID()
	if err != nil {
		return nil, err
	}
	query, err := addressQuery(txid, name)
	if err != nil {
		return nil, err
	}
	dialer := net.Dialer{Timeout: timeout}
	conn, err := dialer.DialContext(ctx, "udp4", server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return nil, err
	}
	if _, err := conn.Write(query); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if isReply(buf[:n], txid) {
			return parseAddresses(buf[:n])
		}
	}
}

// addressQuery builds a recursive QTYPE=A query for name.
func addressQuery(txid uint16, name string) ([]byte, error) {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" || len(name) > 253 {
		return nil, fmt.Errorf("invalid DNS name %q", name)
	}
	msg := make([]byte, 12, 12+len(name)+6)
	binary.BigEndian.PutUint16(msg[0:2], txid)
	binary.BigEndian.PutUint16(msg[2:4], 0x0100) // standard query, recursion desired
	binary.BigEndian.PutUint16(msg[4:6], 1)      // QDCOUNT
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, fmt.Errorf("invalid DNS name %q", name)
		}
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, typeA)
	return binary.BigEndian.AppendUint16(msg, classIN), nil
}

// parseAddresses extracts the A records of a reply; CNAMEs in front of them
// are skipped (the server already followed the chain).
func parseAddresses(msg []byte) ([]netip.Addr, error) {
	errShort := errors.New("malformed DNS reply")
	if len(msg) < 12 {
		return nil, errShort
	}
	if rcode := msg[3] & 0x0f; rcode != 0 {
		return nil, fmt.Errorf("the DNS server answered %s", rcodeName(rcode))
	}
	questions := int(binary.BigEndian.Uint16(msg[4:6]))
	answers := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	var ok bool
	for range questions {
		if off, ok = skipName(msg, off); !ok || off+4 > len(msg) {
			return nil, errShort
		}
		off += 4
	}
	var out []netip.Addr
	for range answers {
		if off, ok = skipName(msg, off); !ok || off+10 > len(msg) {
			return nil, errShort
		}
		rrType := binary.BigEndian.Uint16(msg[off : off+2])
		rrClass := binary.BigEndian.Uint16(msg[off+2 : off+4])
		size := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+size > len(msg) {
			return nil, errShort
		}
		if rrType == typeA && rrClass == classIN && size == 4 {
			out = append(out, netip.AddrFrom4([4]byte(msg[off:off+4])))
		}
		off += size
	}
	if len(out) == 0 {
		return nil, ErrNoAddress
	}
	return out, nil
}

// skipName returns the offset past the (possibly compressed) name at off.
func skipName(msg []byte, off int) (int, bool) {
	for off < len(msg) {
		size := int(msg[off])
		switch {
		case size == 0:
			return off + 1, true
		case size&0xc0 == 0xc0: // a pointer ends the name
			return off + 2, off+2 <= len(msg)
		case size&0xc0 != 0:
			return 0, false
		}
		off += 1 + size
	}
	return 0, false
}

func rcodeName(rcode byte) string {
	switch rcode {
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 5:
		return "REFUSED"
	}
	return fmt.Sprintf("rcode %d", rcode)
}
