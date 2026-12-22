//go:build (e2e_route_policy || e2e_full) && windows

package harness

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// DialThroughSOCKS opens a SOCKS5 (NO-AUTH) connection to inboundAddr,
// requests CONNECT host:port, and returns a connected net.Conn ready for
// payload exchange. Caller is responsible for closing.
//
// Distinct from internal/probe.socks5Connect: that one is a reachability
// probe and closes the conn before returning. The Layer-1 test needs the
// post-CONNECT conn so it can read the upstream's TAG=<name>\n line and
// verify the routing decision end-to-end.
func DialThroughSOCKS(inboundAddr, host string, port uint16, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.Dial("tcp", inboundAddr)
	if err != nil {
		return nil, fmt.Errorf("dial inbound %s: %w", inboundAddr, err)
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send method-select: %w", err)
	}
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read method-select reply: %w", err)
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("server picked method=0x%02x, want 0x00 NO-AUTH", head[1])
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			_ = conn.Close()
			return nil, fmt.Errorf("hostname too long for SOCKS5 DOMAIN ATYP (%d > 255)", len(host))
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	pb := make([]byte, 2)
	binary.BigEndian.PutUint16(pb, port)
	req = append(req, pb...)
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("send CONNECT: %w", err)
	}
	rep := make([]byte, 4)
	if _, err := io.ReadFull(conn, rep); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read CONNECT reply head: %w", err)
	}
	if rep[0] != 0x05 {
		_ = conn.Close()
		return nil, fmt.Errorf("connect reply: bad version 0x%02x", rep[0])
	}
	if rep[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("connect reply: REP=0x%02x (not success); see RFC 1928 §6", rep[1])
	}
	switch rep[3] {
	case 0x01:
		if _, err := io.ReadFull(conn, make([]byte, 4)); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read BND.ADDR ipv4: %w", err)
		}
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read BND.ADDR domain length: %w", err)
		}
		if _, err := io.ReadFull(conn, make([]byte, l[0])); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read BND.ADDR domain: %w", err)
		}
	case 0x04:
		if _, err := io.ReadFull(conn, make([]byte, 16)); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("read BND.ADDR ipv6: %w", err)
		}
	default:
		_ = conn.Close()
		return nil, fmt.Errorf("unsupported BND ATYP 0x%02x", rep[3])
	}
	if _, err := io.ReadFull(conn, make([]byte, 2)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("read BND.PORT: %w", err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}
