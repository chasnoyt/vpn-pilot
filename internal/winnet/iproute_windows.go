//go:build windows

package winnet

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procGetIpInterfaceTable = iphlpapi.NewProc("GetIpInterfaceTable")
	procGetIpInterfaceEntry = iphlpapi.NewProc("GetIpInterfaceEntry")
	procSetIpInterfaceEntry = iphlpapi.NewProc("SetIpInterfaceEntry")
)

// mibIpinterfaceRow mirrors MIB_IPINTERFACE_ROW from netioapi.h. Sizeof on
// amd64 is 168 bytes — the OS writes into this struct in place via
// GetIpInterfaceTable, so any drift makes every byte after the drift
// unreliable. TestMibIpinterfaceRowSize guards against ABI drift.
type mibIpinterfaceRow struct {
	Family                               uint16
	InterfaceLuid                        uint64
	InterfaceIndex                       uint32
	MaxReassemblySize                    uint32
	InterfaceIdentifier                  uint64
	MinRouterAdvertisementInterval       uint32
	MaxRouterAdvertisementInterval       uint32
	AdvertisingEnabled                   uint8
	ForwardingEnabled                    uint8
	WeakHostSend                         uint8
	WeakHostReceive                      uint8
	UseAutomaticMetric                   uint8
	UseNeighborUnreachabilityDetection   uint8
	ManagedAddressConfigurationSupported uint8
	OtherStatefulConfigurationSupported  uint8
	AdvertiseDefaultRoute                uint8
	RouterDiscoveryBehavior              uint32
	DadTransmits                         uint32
	BaseReachableTime                    uint32
	RetransmitTime                       uint32
	PathMtuDiscoveryTimeout              uint32
	LinkLocalAddressBehavior             uint32
	LinkLocalAddressTimeout              uint32
	ZoneIndices                          [16]uint32
	SitePrefixLength                     uint32
	Metric                               uint32
	NlMtu                                uint32
	Connected                            uint8
	SupportsWakeUpPatterns               uint8
	SupportsNeighborDiscovery            uint8
	SupportsRouterDiscovery              uint8
	ReachableTime                        uint32
	TransmitOffload                      uint8
	ReceiveOffload                       uint8
	DisableDefaultRoutes                 uint8
}

type mibIpinterfaceTable struct {
	NumEntries uint32
	Table      [1]mibIpinterfaceRow
}

// IPForwardTable returns IPv4 + IPv6 routes via iphlpapi!GetIpForwardTable2.
// Per-call cost ~150 µs per family. Dual-call (AF_INET + AF_INET6) and merge
// so the result mirrors the previous PowerShell `Get-NetRoute` output.
func IPForwardTable() ([]Route, error) {
	v4, err4 := ipForwardTableFamily(windows.AF_INET)
	v6, err6 := ipForwardTableFamily(windows.AF_INET6)
	if err4 != nil && err6 != nil {
		return nil, fmt.Errorf("v4: %v; v6: %v", err4, err6)
	}
	out := make([]Route, 0, len(v4)+len(v6))
	out = append(out, v4...)
	out = append(out, v6...)
	return out, nil
}

func ipForwardTableFamily(family uint16) ([]Route, error) {
	var table *windows.MibIpForwardTable2
	if err := windows.GetIpForwardTable2(family, &table); err != nil {
		return nil, err
	}
	if table == nil {
		return nil, nil
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))

	rows := table.Rows()
	out := make([]Route, 0, len(rows))
	for i := range rows {
		r := &rows[i]
		nextHop, _ := rawSockaddrInetToAddr(&r.NextHop)
		dest, _ := rawSockaddrInetToAddr(&r.DestinationPrefix.Prefix)
		prefix := fmt.Sprintf("%s/%d", dest.String(), r.DestinationPrefix.PrefixLength)
		out = append(out, Route{
			DestinationPrefix: prefix,
			NextHop:           nextHop,
			InterfaceIndex:    r.InterfaceIndex,
			RouteMetric:       r.Metric,
			Loopback:          r.Loopback != 0,
		})
	}
	return out, nil
}

// IPInterfaceTable returns one row per interface per address family, mirroring
// PowerShell `Get-NetIPInterface` semantics. Allocation is owned by the API:
// the table pointer is freed via FreeMibTable on return.
func IPInterfaceTable() ([]IPInterface, error) {
	var tablePtr *mibIpinterfaceTable
	r1, _, _ := procGetIpInterfaceTable.Call(
		uintptr(windows.AF_UNSPEC),
		uintptr(unsafe.Pointer(&tablePtr)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("GetIpInterfaceTable returned NETIO_STATUS=%d", uint32(r1))
	}
	if tablePtr == nil {
		return nil, nil
	}
	defer windows.FreeMibTable(unsafe.Pointer(tablePtr))

	n := int(tablePtr.NumEntries)
	if n == 0 {
		return nil, nil
	}
	rows := unsafe.Slice(&tablePtr.Table[0], n)
	out := make([]IPInterface, 0, n)
	for i := range rows {
		r := &rows[i]
		out = append(out, IPInterface{
			InterfaceIndex:  r.InterfaceIndex,
			AddressFamily:   addressFamilyString(r.Family),
			InterfaceMetric: r.Metric,
			AutomaticMetric: r.UseAutomaticMetric != 0,
			Connected:       r.Connected != 0,
		})
	}
	return out, nil
}

func addressFamilyString(family uint16) string {
	switch family {
	case windows.AF_INET:
		return "IPv4"
	case windows.AF_INET6:
		return "IPv6"
	}
	return ""
}

// SetIPInterfaceMetric updates the per-family metric of one interface, or
// switches it to automatic (kernel-managed) metric. Mirrors PowerShell
// `Set-NetIPInterface -InterfaceMetric N` / `-AutomaticMetric Enabled` over
// `iphlpapi!SetIpInterfaceEntry` directly — no PowerShell spawn, no
// WmiPrvSE involvement.
//
// MSDN protocol: read the existing row first (so unrelated kernel-managed
// fields like DadTransmits / ZoneIndices survive the round-trip), modify
// the target fields, clear SitePrefixLength (required by some Windows
// builds before SetIpInterfaceEntry), then write back.
func SetIPInterfaceMetric(family uint16, ifIndex uint32, metric uint32, useAutomatic bool) error {
	if ifIndex == 0 {
		return fmt.Errorf("invalid interface index 0")
	}
	if family != windows.AF_INET && family != windows.AF_INET6 {
		return fmt.Errorf("invalid address family %d", family)
	}
	var row mibIpinterfaceRow
	row.Family = family
	row.InterfaceIndex = ifIndex
	r1, _, _ := procGetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return fmt.Errorf("GetIpInterfaceEntry NETIO_STATUS=%d", uint32(r1))
	}
	if useAutomatic {
		row.UseAutomaticMetric = 1
	} else {
		row.UseAutomaticMetric = 0
		row.Metric = metric
	}
	// Per MSDN, SitePrefixLength must be 0 on input to SetIpInterfaceEntry
	// regardless of whether the read returned a non-zero value.
	row.SitePrefixLength = 0
	r1, _, _ = procSetIpInterfaceEntry.Call(uintptr(unsafe.Pointer(&row)))
	if r1 != 0 {
		return fmt.Errorf("SetIpInterfaceEntry NETIO_STATUS=%d", uint32(r1))
	}
	return nil
}

// rawSockaddrInetToAddr converts a SOCKADDR_INET union into a netip.Addr by
// reading the family then casting Data to the right family-specific layout:
//
//	IPv4: Data[0]    = sin_addr (4 bytes, network byte order)
//	IPv6: Data[1..4] = sin6_addr (16 bytes, network byte order)
//	      Data[0]    = sin6_flowinfo (skipped),
//	      Data[5]    = sin6_scope_id (skipped — we don't surface zones).
func rawSockaddrInetToAddr(s *windows.RawSockaddrInet) (netip.Addr, bool) {
	switch s.Family {
	case windows.AF_INET:
		var b [4]byte
		copy(b[:], (*[4]byte)(unsafe.Pointer(&s.Data[0]))[:])
		return netip.AddrFrom4(b), true
	case windows.AF_INET6:
		var b [16]byte
		copy(b[:], (*[16]byte)(unsafe.Pointer(&s.Data[1]))[:])
		return netip.AddrFrom16(b).Unmap(), true
	}
	return netip.Addr{}, false
}
