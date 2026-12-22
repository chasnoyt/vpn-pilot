package dnsprobe

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"
)

// wsaeConnRefused is WSAECONNREFUSED: Go surfaces the raw winsock value on
// Windows, which is not syscall.ECONNREFUSED there.
const wsaeConnRefused = syscall.Errno(10061)

// TCPAnswered dials hostport over TCP with the outgoing interface pinned to
// ifIndex (IP_UNICAST_IF, same pin as Query) and reports whether the far end
// answered: a completed handshake OR a reset both prove that packets crossed
// the tunnel and came back; only silence (timeout, unreachable) does not.
//
// The pin matters as much here as for DNS: unpinned, the SYN goes into
// sing-box's TUN, whose stack completes the handshake itself before it dials
// anything (singbox-answers-connect-before-dialing) — every destination
// "answers" in about a millisecond. ifIndex 0 is refused for that reason.
//
// The caller must pass an address literal: resolving a name here would ask the
// system resolver, which is sing-box again.
func TCPAnswered(ctx context.Context, hostport string, ifIndex uint32, timeout time.Duration) (bool, error) {
	if ifIndex == 0 {
		return false, errors.New("tcp probe: an unpinned dial measures the local TUN, not the tunnel")
	}
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false, err
	}
	if net.ParseIP(host) == nil {
		return false, errors.New("tcp probe: address literal required, got a name")
	}
	dialer := net.Dialer{
		Timeout: timeout,
		Control: func(_, _ string, c syscall.RawConn) error {
			var soErr error
			if err := c.Control(func(fd uintptr) { soErr = setUnicastIF(fd, ifIndex) }); err != nil {
				return err
			}
			return soErr
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp4", hostport)
	if err == nil {
		_ = conn.Close()
		return true, nil
	}
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, wsaeConnRefused) {
		return true, nil
	}
	return false, err
}
