//go:build windows

package dynbypass

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/winproc"
)

// Iphlpapi constants — mirror SDK iprtrmib.h. Inlined for the same reason as
// in internal/portconflict: one self-contained file beats a shared micro
// package for two constants.
const (
	afINet = 2 // AF_INET

	// TCP_TABLE_OWNER_PID_CONNECTIONS returns one row per non-listening
	// socket (every state incl. SYN_SENT — a client mid-reconnect to a dead
	// node still teaches us its endpoint) with the owning PID.
	tcpTableOwnerPIDConnections = 4

	insufficientBuffer = uintptr(122) // ERROR_INSUFFICIENT_BUFFER
	noError            = uintptr(0)
)

// mibTcprowOwnerPID mirrors MIB_TCPROW_OWNER_PID from iprtrmib.h. Field types
// (DWORD = uint32) and order must match exactly — Windows writes into this
// struct in-place. dwRemoteAddr is an IPv4 address in network byte order
// packed into the DWORD; dwRemotePort carries the port in its low two bytes,
// network-endian.
type mibTcprowOwnerPID struct {
	State      uint32
	LocalAddr  uint32
	LocalPort  uint32
	RemoteAddr uint32
	RemotePort uint32
	OwningPID  uint32
}

type mibTcpTableOwnerPID struct {
	NumEntries uint32
	Table      [1]mibTcprowOwnerPID
}

var (
	modIphlpapi             = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetExtendedTcpTable = modIphlpapi.NewProc("GetExtendedTcpTable")
)

// CollectClientEndpoints returns the remote endpoints of every TCP socket
// (IPv4) owned by a process whose normalized executable name is in procs.
// This is the ONE place process attribution still happens — a periodic
// supervisor scan instead of sing-box's per-flow lookup. One Toolhelp32
// snapshot plus one table fetch per call; both are the same syscalls the old
// in-path lookup burned per connection.
//
// Known limitation: UDP-only endpoints (QUIC/hysteria nodes) are invisible —
// the extended UDP table carries no remote address. Traffic to such a node
// from the client loops through the TUN into the client itself (double
// tunnel), which degrades but does not break; the static
// admin_bypass/route-exclude lists remain the right place for known
// UDP-heavy nodes.
func CollectClientEndpoints(procs map[string]bool) ([]Endpoint, error) {
	if len(procs) == 0 {
		return nil, nil
	}
	snap, err := winproc.Snapshot()
	if err != nil {
		return nil, fmt.Errorf("process snapshot: %w", err)
	}
	owners := map[uint32]string{}
	for _, p := range snap {
		if name := NormalizeProcessName(p.Name); procs[name] {
			owners[p.PID] = name
		}
	}
	if len(owners) == 0 {
		return nil, nil
	}

	var size uint32
	ret, _, _ := procGetExtendedTcpTable.Call(
		0,
		uintptr(unsafe.Pointer(&size)),
		0, // bOrder = FALSE
		afINet,
		tcpTableOwnerPIDConnections,
		0,
	)
	if ret != insufficientBuffer {
		return nil, fmt.Errorf("probe GetExtendedTcpTable returned %d", ret)
	}
	if size == 0 {
		return nil, nil
	}
	// The table can GROW between the size probe and the fetch — guaranteed to
	// happen during exactly the socket churn this scanner exists to observe
	// (seen live 2026-09-01 13:22, mid karing flap). Each failed call updates
	// size to the new requirement; retry with headroom instead of giving up.
	var buf []byte
	for attempt := 0; ; attempt++ {
		size += 4096 // headroom so a few more connections don't force another lap
		buf = make([]byte, size)
		ret, _, _ = procGetExtendedTcpTable.Call(
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(unsafe.Pointer(&size)),
			0,
			afINet,
			tcpTableOwnerPIDConnections,
			0,
		)
		if ret == noError {
			break
		}
		if ret == insufficientBuffer && attempt < 3 {
			continue
		}
		return nil, fmt.Errorf("GetExtendedTcpTable returned %d", ret)
	}

	table := (*mibTcpTableOwnerPID)(unsafe.Pointer(&buf[0]))
	rowSize := unsafe.Sizeof(mibTcprowOwnerPID{})
	first := unsafe.Pointer(&table.Table[0])

	var out []Endpoint
	for i := uint32(0); i < table.NumEntries; i++ {
		row := (*mibTcprowOwnerPID)(unsafe.Pointer(uintptr(first) + uintptr(i)*rowSize))
		proc, ok := owners[row.OwningPID]
		if !ok {
			continue
		}
		port := (row.RemotePort&0xFF)<<8 | (row.RemotePort>>8)&0xFF
		if port == 0 {
			continue
		}
		v := row.RemoteAddr
		addr := netip.AddrFrom4([4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)})
		out = append(out, Endpoint{Addr: addr, Proc: proc})
	}
	return out, nil
}
