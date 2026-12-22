//go:build windows

package uplink

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// ErrProbeUnsupported means the pinned probe could not be set up at all, so
// its silence says nothing about the uplink.
var ErrProbeUnsupported = errors.New("uplink: pinned probe unsupported")

// ipUnicastIF is IP_UNICAST_IF (ws2ipdef.h); x/sys/windows does not export it.
const ipUnicastIF = 31

// dialPinned opens a TCP connection to target with the socket pinned to
// ifIndex and closes it. Unpinned, the SYN would follow the routing table into
// sing-box's TUN, which completes a handshake for any destination — measured
// 2026-10-02: 192.0.2.1:443 "connected" in 1 ms unpinned, timed out pinned,
// while 1.1.1.1/8.8.8.8/9.9.9.9:443 connected pinned in 97-142 ms.
func dialPinned(ctx context.Context, ifIndex uint32, target string, timeout time.Duration) error {
	var setErr error
	d := net.Dialer{
		Timeout: timeout,
		Control: func(_, _ string, c syscall.RawConn) error {
			if err := c.Control(func(fd uintptr) { setErr = setUnicastIF(fd, ifIndex) }); err != nil {
				return err
			}
			return setErr
		},
	}
	conn, err := d.DialContext(ctx, "tcp4", target)
	if err != nil {
		if setErr != nil {
			return errors.Join(ErrProbeUnsupported, setErr)
		}
		return err
	}
	return conn.Close()
}

// setUnicastIF writes the IPv4 IP_UNICAST_IF option. The index goes in
// NETWORK byte order inside a host-order int — the same byte dance as
// internal/dnsprobe (see its comment for the full explanation).
func setUnicastIF(fd uintptr, ifIndex uint32) error {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], ifIndex)
	value := int(binary.LittleEndian.Uint32(b[:]))
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, value)
}
