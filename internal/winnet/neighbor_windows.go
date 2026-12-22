//go:build windows

package winnet

import (
	"fmt"
	"net/netip"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var procResolveIpNetEntry2 = iphlpapi.NewProc("ResolveIpNetEntry2")

// mibIpnetRow2 mirrors MIB_IPNET_ROW2 from netioapi.h (88 bytes on amd64;
// TestMibIpnetRow2Size guards the layout — the OS writes into it in place).
type mibIpnetRow2 struct {
	Address               windows.RawSockaddrInet // SOCKADDR_INET, 28 bytes
	InterfaceIndex        uint32
	InterfaceLuid         uint64
	PhysicalAddress       [32]byte // IF_MAX_PHYS_ADDRESS_LENGTH
	PhysicalAddressLength uint32
	State                 int32 // NL_NEIGHBOR_STATE
	Flags                 uint8 // IsRouter:1, IsUnreachable:1
	_                     [3]byte
	ReachabilityTime      uint32
}

// ResolveNeighbor actively resolves addr's link-layer address on ifIndex
// (iphlpapi!ResolveIpNetEntry2: ARP request for IPv4). It is the cheapest
// end-to-end question that can be put to a VPN adapter's driver without
// leaving the machine: a Cisco virtual adapter answers ARP for its virtual
// gateway itself (MAC 00-11-22-33-44-55) while its agent passes traffic, and
// stops answering when the data path is stuck — the 2026-11-02 state where
// the adapter stayed Up for 8 hours and not one packet entered the tunnel.
//
// Blocking: the stack retransmits for a few seconds before it gives up.
// Callers run it under their own deadline. A failed resolution is not an
// error: it returns the neighbor with no MAC and the error the API gave.
func ResolveNeighbor(ifIndex uint32, addr netip.Addr) (Neighbor, error) {
	out := Neighbor{Addr: addr, State: NeighborUnreachable}
	if ifIndex == 0 || !addr.Is4() {
		return out, fmt.Errorf("resolve neighbor: need an IPv4 address and an interface index")
	}
	var row mibIpnetRow2
	row.Address.Family = windows.AF_INET
	a4 := addr.As4()
	copy((*[4]byte)(unsafe.Pointer(&row.Address.Data[0]))[:], a4[:])
	row.InterfaceIndex = ifIndex
	r1, _, _ := procResolveIpNetEntry2.Call(uintptr(unsafe.Pointer(&row)), 0)
	out.State = NeighborState(row.State)
	if r1 != 0 {
		return out, windows.Errno(r1)
	}
	n := int(row.PhysicalAddressLength)
	if n > len(row.PhysicalAddress) {
		n = len(row.PhysicalAddress)
	}
	parts := make([]string, 0, n)
	for _, b := range row.PhysicalAddress[:n] {
		parts = append(parts, fmt.Sprintf("%02X", b))
	}
	out.MAC = strings.Join(parts, "-")
	return out, nil
}
