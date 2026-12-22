//go:build windows

package winnet

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	ifMaxStringSize        = 256 // IF_MAX_STRING_SIZE; +1 for trailing NUL
	ifMaxPhysAddressLength = 32  // IF_MAX_PHYS_ADDRESS_LENGTH

	ifOperStatusUp = 1 // IF_OPER_STATUS::IfOperStatusUp from netioapi.h

	netIfAdminStatusDown = 2 // NET_IF_ADMIN_STATUS::NET_IF_ADMIN_STATUS_DOWN
)

// mibIfRow2 mirrors MIB_IF_ROW2 from netioapi.h. The Windows kernel writes into
// this struct in place via GetIfTable2, so field order, types, and natural
// alignment must exactly match the SDK layout — any drift makes every byte
// after the drift unreliable for *every* row in the table. TestMibIfRow2Size
// guards the sizeof so a future SDK change is caught at test time.
type mibIfRow2 struct {
	InterfaceLuid               uint64
	InterfaceIndex              uint32
	InterfaceGuid               windows.GUID
	Alias                       [ifMaxStringSize + 1]uint16
	Description                 [ifMaxStringSize + 1]uint16
	PhysicalAddressLength       uint32
	PhysicalAddress             [ifMaxPhysAddressLength]uint8
	PermanentPhysicalAddress    [ifMaxPhysAddressLength]uint8
	Mtu                         uint32
	Type                        uint32
	TunnelType                  uint32
	MediaType                   uint32
	PhysicalMediumType          uint32
	AccessType                  uint32
	DirectionType               uint32
	InterfaceAndOperStatusFlags uint8 // 8 packed BOOLEAN bit fields in C
	// Go inserts 3 bytes of padding here to 4-align OperStatus.
	OperStatus        uint32
	AdminStatus       uint32
	MediaConnectState uint32
	NetworkGuid       windows.GUID
	ConnectionType    uint32
	// Go inserts 4 bytes of padding here to 8-align TransmitLinkSpeed.
	TransmitLinkSpeed  uint64
	ReceiveLinkSpeed   uint64
	InOctets           uint64
	InUcastPkts        uint64
	InNUcastPkts       uint64
	InDiscards         uint64
	InErrors           uint64
	InUnknownProtos    uint64
	InUcastOctets      uint64
	InMulticastOctets  uint64
	InBroadcastOctets  uint64
	OutOctets          uint64
	OutUcastPkts       uint64
	OutNUcastPkts      uint64
	OutDiscards        uint64
	OutErrors          uint64
	OutUcastOctets     uint64
	OutMulticastOctets uint64
	OutBroadcastOctets uint64
	OutQLen            uint64
}

// mibIfTable2 mirrors MIB_IF_TABLE2: ULONG NumEntries followed by an inline
// array of MIB_IF_ROW2. We never construct one — GetIfTable2 returns a pointer
// we cast and FreeMibTable when done. Go inserts 4 bytes of padding after
// NumEntries so Table[0].InterfaceLuid lands on an 8-byte boundary, matching
// the Windows ABI.
type mibIfTable2 struct {
	NumEntries uint32
	Table      [1]mibIfRow2
}

var (
	iphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procGetIfTable2  = iphlpapi.NewProc("GetIfTable2")
	procFreeMibTable = iphlpapi.NewProc("FreeMibTable")
)

// IfTable2 returns one IfRow2 per interface from iphlpapi!GetIfTable2. The
// underlying syscall is roughly 100 µs and never touches WmiPrvSE — it queries
// NDIS state in-process. Best-effort: a NETIO_STATUS != 0 surfaces as an error
// the same way the previous PowerShell path surfaced exec failures.
func IfTable2() ([]IfRow2, error) {
	var tablePtr *mibIfTable2
	r1, _, _ := procGetIfTable2.Call(uintptr(unsafe.Pointer(&tablePtr)))
	if r1 != 0 {
		return nil, fmt.Errorf("GetIfTable2 returned NETIO_STATUS=%d", uint32(r1))
	}
	if tablePtr == nil {
		return nil, fmt.Errorf("GetIfTable2 returned nil table pointer")
	}
	defer procFreeMibTable.Call(uintptr(unsafe.Pointer(tablePtr)))

	n := int(tablePtr.NumEntries)
	if n == 0 {
		return nil, nil
	}
	rows := unsafe.Slice(&tablePtr.Table[0], n)

	out := make([]IfRow2, 0, n)
	for i := range rows {
		row := &rows[i]
		out = append(out, IfRow2{
			Alias:         windows.UTF16ToString(row.Alias[:]),
			Description:   windows.UTF16ToString(row.Description[:]),
			IfIndex:       row.InterfaceIndex,
			IfType:        row.Type,
			Luid:          row.InterfaceLuid,
			InterfaceGuid: guidString(row.InterfaceGuid),
			OperStatusUp:  row.OperStatus == ifOperStatusUp,
			AdminDown:     row.AdminStatus == netIfAdminStatusDown,
			InOctets:      row.InOctets,
			OutOctets:     row.OutOctets,
		})
	}
	return out, nil
}

// guidString renders a GUID in the registry/COM display form
// ("{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}", upper-case). The all-zero GUID
// is reported as "" so callers can test for absence with a plain comparison.
func guidString(g windows.GUID) string {
	if g == (windows.GUID{}) {
		return ""
	}
	return g.String()
}
