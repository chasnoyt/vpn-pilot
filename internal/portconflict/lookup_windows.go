//go:build windows

package portconflict

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/winproc"
)

// Iphlpapi constants — mirror SDK iprtrmib.h / tcpestats.h. We deliberately
// inline the few we need rather than pulling in a sibling package so this
// stays one self-contained file.
const (
	afINet = 2 // AF_INET

	// TCP_TABLE_OWNER_PID_LISTENER returns one row per listening socket with
	// the owning PID. Matches the SDK enum value.
	tcpTableOwnerPIDListener = 3

	insufficientBuffer = uintptr(122) // ERROR_INSUFFICIENT_BUFFER
	noError            = uintptr(0)
)

// mibTcprowOwnerPID mirrors MIB_TCPROW_OWNER_PID from iprtrmib.h. Field types
// (DWORD = uint32) and order must match exactly — Windows writes into this
// struct in-place.
//
// dwLocalAddr / dwLocalPort are big-endian network-byte-order values packed
// into uint32; the high two bytes of dwLocalPort are zero, the low two are
// the port. We re-byteorder them on read.
type mibTcprowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

// mibTcpTableOwnerPID is the variable-length wrapper: a count followed by
// `Count` rows. We allocate a flat byte buffer of the size iphlpapi tells us
// it needs, then re-interpret it through this header.
type mibTcpTableOwnerPID struct {
	NumEntries uint32
	// Table is a flexible array; we index into it via pointer arithmetic
	// from the buffer's base, not through this field. Kept here for shape
	// documentation only.
	Table [1]mibTcprowOwnerPID
}

var (
	modIphlpapi              = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable  = modIphlpapi.NewProc("GetExtendedTcpTable")
)

// Lookup returns the process listening on the given local TCP port (IPv4
// only). Returns ErrNotFound when no socket matches. Errors other than
// ErrNotFound mean the OS call failed; callers should treat the BindConflict
// category as still valid but skip metadata enrichment.
//
// PID 0 (System Idle / kernel) listeners are returned as-is — they are
// extremely rare for user-bindable ports but the caller can decide whether
// to display them.
func Lookup(port int) (Listener, error) {
	if port <= 0 || port > 65535 {
		return Listener{}, fmt.Errorf("portconflict: invalid port %d", port)
	}

	// First call probes for the required buffer size: pass size=0, expect
	// ERROR_INSUFFICIENT_BUFFER with size set to the needed byte count.
	var size uint32
	ret, _, _ := procGetExtendedTcpTable.Call(
		0,                              // pTcpTable
		uintptr(unsafe.Pointer(&size)), // pdwSize
		0,                              // bOrder = FALSE
		afINet,                         // ulAf
		tcpTableOwnerPIDListener,       // TableClass
		0,                              // Reserved
	)
	if ret != insufficientBuffer {
		return Listener{}, fmt.Errorf("portconflict: probe GetExtendedTcpTable returned %d", ret)
	}
	if size == 0 {
		// Defensive: shouldn't happen — even an empty table returns size of
		// the header. Treat as not-found rather than panic on a 0-byte alloc.
		return Listener{}, ErrNotFound
	}

	buf := make([]byte, size)
	ret, _, _ = procGetExtendedTcpTable.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&size)),
		0,
		afINet,
		tcpTableOwnerPIDListener,
		0,
	)
	if ret != noError {
		return Listener{}, fmt.Errorf("portconflict: GetExtendedTcpTable returned %d", ret)
	}

	// Re-interpret the buffer head as the table header to read NumEntries,
	// then walk rows by direct pointer arithmetic into the same buffer.
	table := (*mibTcpTableOwnerPID)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibTcprowOwnerPID{})
	// Address of the first row inside the same buffer.
	first := unsafe.Pointer(&table.Table[0])

	for i := uint32(0); i < table.NumEntries; i++ {
		row := (*mibTcprowOwnerPID)(unsafe.Pointer(
			uintptr(first) + uintptr(i)*rowSize,
		))
		// Local port is in network byte order packed into the low 16 bits.
		got := int((row.LocalPort&0xFF)<<8 | (row.LocalPort>>8)&0xFF)
		if got != port {
			continue
		}
		pid := int(row.OwningPID)
		return enrich(pid), nil
	}
	return Listener{}, ErrNotFound
}

// enrich looks the PID up in the process snapshot and returns a Listener
// with the canonical process name + best-effort path. Falls back to a
// PID-only Listener when the snapshot fails.
func enrich(pid int) Listener {
	l := Listener{PID: pid}
	procs, err := winproc.Snapshot()
	if err != nil {
		return l
	}
	for _, p := range procs {
		if int(p.PID) == pid {
			l.ProcessName = p.Name
			l.Path = p.Path
			return l
		}
	}
	return l
}
