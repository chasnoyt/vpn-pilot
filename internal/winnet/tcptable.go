package winnet

import "net/netip"

// TCPTableClass selects which subset of TCP connections GetExtendedTcpTable
// returns. We only use the OWNER_PID variants because attribution to a process
// is the whole point — without PID we can't enrich port rows with process
// names downstream.
type TCPTableClass uint32

const (
	// TCPTableListen returns LISTEN-state sockets only (TCP_TABLE_OWNER_PID_LISTENER).
	TCPTableListen TCPTableClass = 3
	// TCPTableAll returns every TCP socket regardless of state (TCP_TABLE_OWNER_PID_ALL).
	TCPTableAll TCPTableClass = 5
)

// TCPState mirrors MIB_TCP_STATE from tcpmib.h.
type TCPState uint32

const (
	TCPStateClosed    TCPState = 1
	TCPStateListen    TCPState = 2
	TCPStateSynSent   TCPState = 3
	TCPStateSynRcvd   TCPState = 4
	TCPStateEstab     TCPState = 5
	TCPStateFinWait1  TCPState = 6
	TCPStateFinWait2  TCPState = 7
	TCPStateCloseWait TCPState = 8
	TCPStateClosing   TCPState = 9
	TCPStateLastAck   TCPState = 10
	TCPStateTimeWait  TCPState = 11
	TCPStateDeleteTcb TCPState = 12
)

// TCPRow is one row from GetExtendedTcpTable, normalised so callers don't have
// to care about IPv4 vs IPv6 byte-order conversions or struct padding. AddrPort
// holds the IP family natively.
type TCPRow struct {
	LocalAddr  netip.AddrPort
	RemoteAddr netip.AddrPort
	State      TCPState
	OwningPID  uint32
}
