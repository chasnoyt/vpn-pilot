//go:build windows

package winnet

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	afInet  = 2  // AF_INET
	afInet6 = 23 // AF_INET6
)

var procGetExtendedTcpTable = iphlpapi.NewProc("GetExtendedTcpTable")

// mibTcprowOwnerPid mirrors MIB_TCPROW_OWNER_PID. Layout note: dwLocalAddr /
// dwRemoteAddr are IPv4 in network byte order packed into a DWORD; dwLocalPort
// / dwRemotePort are 16-bit ports stored network-byte-order in the low 16 bits
// of a DWORD with the upper 16 bits uninitialized. Both must be byte-swapped.
type mibTcprowOwnerPid struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPid  uint32
}

type mibTcptableOwnerPid struct {
	NumEntries uint32
	Table      [1]mibTcprowOwnerPid
}

// mibTcp6rowOwnerPid mirrors MIB_TCP6ROW_OWNER_PID. ucLocalAddr / ucRemoteAddr
// are 16-byte IPv6 addresses already in network byte order — copy directly.
type mibTcp6rowOwnerPid struct {
	LocalAddr     [16]byte
	LocalScopeId  uint32
	LocalPort     uint32
	RemoteAddr    [16]byte
	RemoteScopeId uint32
	RemotePort    uint32
	State         uint32
	OwningPid     uint32
}

type mibTcp6tableOwnerPid struct {
	NumEntries uint32
	Table      [1]mibTcp6rowOwnerPid
}

// TCPTable returns IPv4 + IPv6 TCP connections matching the requested class.
// Per-call cost is ~200 µs total (one syscall per family). Failures from one
// family are tolerated as long as the other succeeds — IPv6 is sometimes
// disabled or unavailable, and that should not break port discovery.
func TCPTable(class TCPTableClass) ([]TCPRow, error) {
	v4, err4 := tcpTableV4(uint32(class))
	v6, err6 := tcpTableV6(uint32(class))
	if err4 != nil && err6 != nil {
		return nil, fmt.Errorf("v4: %v; v6: %v", err4, err6)
	}
	out := make([]TCPRow, 0, len(v4)+len(v6))
	out = append(out, v4...)
	out = append(out, v6...)
	return out, nil
}

func tcpTableV4(class uint32) ([]TCPRow, error) {
	var size uint32
	ret, _, _ := procGetExtendedTcpTable.Call(
		0, uintptr(unsafe.Pointer(&size)), 0, afInet, uintptr(class), 0)
	if windows.Errno(ret) != windows.ERROR_INSUFFICIENT_BUFFER {
		if ret == 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("GetExtendedTcpTable v4 size probe: %d", uint32(ret))
	}
	if size < 4 {
		return nil, nil
	}
	buf := make([]byte, size)
	ret, _, _ = procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)),
		0, afInet, uintptr(class), 0)
	if ret != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable v4: %d", uint32(ret))
	}
	table := (*mibTcptableOwnerPid)(unsafe.Pointer(&buf[0]))
	if table.NumEntries == 0 {
		return nil, nil
	}
	rows := unsafe.Slice(&table.Table[0], int(table.NumEntries))
	out := make([]TCPRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, TCPRow{
			LocalAddr:  v4AddrPort(r.LocalAddr, r.LocalPort),
			RemoteAddr: v4AddrPort(r.RemoteAddr, r.RemotePort),
			State:      TCPState(r.State),
			OwningPID:  r.OwningPid,
		})
	}
	return out, nil
}

func tcpTableV6(class uint32) ([]TCPRow, error) {
	var size uint32
	ret, _, _ := procGetExtendedTcpTable.Call(
		0, uintptr(unsafe.Pointer(&size)), 0, afInet6, uintptr(class), 0)
	if windows.Errno(ret) != windows.ERROR_INSUFFICIENT_BUFFER {
		if ret == 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("GetExtendedTcpTable v6 size probe: %d", uint32(ret))
	}
	if size < 4 {
		return nil, nil
	}
	buf := make([]byte, size)
	ret, _, _ = procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)),
		0, afInet6, uintptr(class), 0)
	if ret != 0 {
		return nil, fmt.Errorf("GetExtendedTcpTable v6: %d", uint32(ret))
	}
	table := (*mibTcp6tableOwnerPid)(unsafe.Pointer(&buf[0]))
	if table.NumEntries == 0 {
		return nil, nil
	}
	rows := unsafe.Slice(&table.Table[0], int(table.NumEntries))
	out := make([]TCPRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, TCPRow{
			LocalAddr:  v6AddrPort(r.LocalAddr, r.LocalPort),
			RemoteAddr: v6AddrPort(r.RemoteAddr, r.RemotePort),
			State:      TCPState(r.State),
			OwningPID:  r.OwningPid,
		})
	}
	return out, nil
}

// v4AddrPort decodes the network-byte-order DWORD pair into a netip.AddrPort.
// dwAddr stores the IPv4 octets [a,b,c,d] in memory order, so reading the four
// least-significant bytes left-to-right yields the canonical dotted-quad.
func v4AddrPort(dwAddr, dwPort uint32) netip.AddrPort {
	addr := netip.AddrFrom4([4]byte{
		byte(dwAddr),
		byte(dwAddr >> 8),
		byte(dwAddr >> 16),
		byte(dwAddr >> 24),
	})
	return netip.AddrPortFrom(addr, ntohs(dwPort))
}

// v6AddrPort wraps a 16-byte IPv6 address (already network byte order) plus a
// network-byte-order port DWORD. Unmap collapses ::ffff:1.2.3.4 forms back to
// IPv4 so callers don't see the same listener twice if Windows reports it via
// both families.
func v6AddrPort(b16 [16]byte, dwPort uint32) netip.AddrPort {
	addr := netip.AddrFrom16(b16).Unmap()
	return netip.AddrPortFrom(addr, ntohs(dwPort))
}

// ntohs swaps the low two bytes of a DWORD-packed network-byte-order port to
// host order.
func ntohs(p uint32) uint16 {
	return uint16(p&0xff)<<8 | uint16((p>>8)&0xff)
}
