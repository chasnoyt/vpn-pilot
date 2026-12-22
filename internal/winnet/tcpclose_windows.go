//go:build windows

package winnet

import (
	"net/netip"
	"unsafe"
)

var procSetTcpEntry = iphlpapi.NewProc("SetTcpEntry")

// mibTcprow mirrors MIB_TCPROW from tcpmib.h. The first field is a union of a
// DWORD and the MIB_TCP_STATE enum; both are 4 bytes, so a plain uint32 is the
// whole story.
type mibTcprow struct {
	dwState      uint32
	dwLocalAddr  uint32
	dwLocalPort  uint32
	dwRemoteAddr uint32
	dwRemotePort uint32
}

// CloseTCPConnection deletes the TCB of one established connection, which the
// owning process observes as a reset. The process itself is untouched: it
// stays alive, loses that socket, and reconnects on its own terms.
//
// This is the only lever over a loopback bypass. A process talking to an
// underlay's local proxy port is unreachable by routing rules (127.0.0.1 is
// never routed) and by Windows Firewall (loopback is exempt from its filters),
// so the connection cannot be redirected or blocked -- only ended, after which
// the next one is made in whatever state the machine is in now.
//
// Addressing is by the four-tuple, not by a handle, so the row must be the
// CLIENT side of the pair: passing the listener's row would delete the
// underlay's own socket instead of the leaking application's.
//
// Requires an elevated process; see ErrCloseNeedsElevation for how Windows
// actually reports the refusal, and ErrCloseRefused for the same codes coming
// back to a process that has the rights.
func CloseTCPConnection(local, remote netip.AddrPort) error {
	la, lp, ra, rp, err := tcpRowFields(local, remote)
	if err != nil {
		return err
	}
	row := mibTcprow{
		dwState:      uint32(TCPStateDeleteTcb),
		dwLocalAddr:  la,
		dwLocalPort:  lp,
		dwRemoteAddr: ra,
		dwRemotePort: rp,
	}
	ret, _, _ := procSetTcpEntry.Call(uintptr(unsafe.Pointer(&row)))
	elevated, err := isElevatedFn()
	return classifyCloseCode(uint32(ret), err == nil && elevated, local, remote)
}
