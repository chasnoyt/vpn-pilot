package winnet

import (
	"errors"
	"fmt"
	"net/netip"

	"singbox-watchdog/internal/admin"
)

// Failure modes of CloseTCPConnection that a caller must tell apart: one means
// "this connection can never be closed", one "this process cannot close it",
// and one "this row was not closable right now". The first two are reasons to
// stop retrying; the third is a per-row outcome the next observation settles.
var (
	// ErrCloseUnsupported means the endpoint pair cannot be expressed as a
	// MIB_TCPROW. SetTcpEntry is the only public way to delete a TCB and it
	// takes an IPv4 row; iphlpapi ships no IPv6 counterpart, so an IPv6 bypass
	// can be observed and reported but not closed.
	ErrCloseUnsupported = errors.New("winnet: SetTcpEntry takes IPv4 connections only")

	// ErrCloseNeedsElevation means the call was refused for lack of rights.
	// Measured on Windows 10 2026-09-16: an unelevated caller gets
	// ERROR_MR_MID_NOT_FOUND (317), not the documented ERROR_ACCESS_DENIED (5),
	// and the connection stays up. Mapping both codes here keeps the next
	// reader from hunting a bug in the row layout that is not there.
	ErrCloseNeedsElevation = errors.New("winnet: SetTcpEntry needs an elevated process")

	// ErrCloseRefused means SetTcpEntry returned one of the two "no rights"
	// codes to a process that IS elevated, so rights are not the reason.
	// Measured 2026-09-27 05:07: the elevated pilot got it for a row whose
	// owner was off the port 20s later, and closed another row of the same
	// owner 29 minutes on; the row had most likely left ESTABLISHED between
	// the table snapshot and the call. Blaming elevation from the code alone
	// told the user to start an already-elevated pilot elevated, and made
	// enforcement give up on a socket it could close.
	ErrCloseRefused = errors.New("winnet: SetTcpEntry refused the row although the process is elevated; the connection has most likely already closed")
)

// Win32 codes SetTcpEntry returns when the caller lacks rights. 317 is not
// documented for this function; it is what the OS actually returns.
const (
	errAccessDenied  = 5
	errMRMidNotFound = 317
)

// isElevatedFn is the admin.IsElevated seam; tests pin it.
var isElevatedFn = admin.IsElevated

// classifyCloseCode maps a SetTcpEntry return code to the caller-facing error.
// The two "no rights" codes are read together with the process's own token,
// because the code alone does not say whether rights were the problem.
func classifyCloseCode(code uint32, elevated bool, local, remote netip.AddrPort) error {
	switch code {
	case 0:
		return nil
	case errAccessDenied, errMRMidNotFound:
		if elevated {
			return fmt.Errorf("%w (SetTcpEntry(%s -> %s) returned %d)", ErrCloseRefused, local, remote, code)
		}
		return ErrCloseNeedsElevation
	default:
		return fmt.Errorf("SetTcpEntry(%s -> %s): %d", local, remote, code)
	}
}

// tcpRowFields converts an endpoint pair into the four MIB_TCPROW address and
// port fields. Both are in network byte order inside the low bits of a DWORD:
// the address in inet_addr() layout (first octet in the low byte), the port as
// htons(). Kept separate from the syscall so the conversion is testable on any
// platform -- a silent byte-order slip here would delete somebody else's
// connection, which is not a mistake worth discovering in production.
func tcpRowFields(local, remote netip.AddrPort) (localAddr, localPort, remoteAddr, remotePort uint32, err error) {
	la, ok := addrToMIB(local.Addr())
	if !ok {
		return 0, 0, 0, 0, ErrCloseUnsupported
	}
	ra, ok := addrToMIB(remote.Addr())
	if !ok {
		return 0, 0, 0, 0, ErrCloseUnsupported
	}
	return la, portToMIB(local.Port()), ra, portToMIB(remote.Port()), nil
}

// addrToMIB renders an IPv4 address the way inet_addr() does. IPv4-in-IPv6 is
// unmapped first: the TCP table can hand back either spelling for the same
// socket, and refusing the mapped form would make closability depend on how
// the row happened to be decoded.
func addrToMIB(a netip.Addr) (uint32, bool) {
	a = a.Unmap()
	if !a.Is4() {
		return 0, false
	}
	b := a.As4()
	return uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2])<<16 | uint32(b[3])<<24, true
}

// portToMIB is htons() widened to a DWORD.
func portToMIB(p uint16) uint32 {
	return uint32(p&0xFF)<<8 | uint32(p>>8)
}
