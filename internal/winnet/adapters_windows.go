//go:build windows

package winnet

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	gaaFlagSkipAnycast          = 0x0002
	gaaFlagSkipMulticast        = 0x0004
	gaaFlagIncludeAllInterfaces = 0x0100

	ifOperStatusUpAdapter = 1 // IfOperStatusUp; same enum as MIB_IF_ROW2.OperStatus
)

// AdaptersAddresses calls iphlpapi!GetAdaptersAddresses with
// GAA_FLAG_INCLUDE_ALL_INTERFACES so hidden adapters (TUN/TAP that the OS
// hides from non-elevated callers by default) are present, matching the old
// `Get-NetAdapter -IncludeHidden` semantics. Multicast/anycast addresses are
// skipped — we only need DNS resolvers and basic identity.
func AdaptersAddresses() ([]AdapterAddress, error) {
	const family = windows.AF_UNSPEC
	const flags = uint32(gaaFlagSkipAnycast | gaaFlagSkipMulticast | gaaFlagIncludeAllInterfaces)

	// Pre-allocate 15 KiB; on overflow the API returns the required size.
	size := uint32(15000)
	for tries := 0; tries < 4; tries++ {
		buf := make([]byte, size)
		head := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(family, flags, 0, head, &size)
		if err == nil {
			return collectAdapterAddresses(head), nil
		}
		if err == windows.ERROR_BUFFER_OVERFLOW {
			// API set `size` to the actual requirement; loop and retry.
			continue
		}
		return nil, err
	}
	return nil, windows.ERROR_BUFFER_OVERFLOW
}

func collectAdapterAddresses(head *windows.IpAdapterAddresses) []AdapterAddress {
	var out []AdapterAddress
	for cur := head; cur != nil; cur = cur.Next {
		var dns []netip.Addr
		for d := cur.FirstDnsServerAddress; d != nil; d = d.Next {
			if addr, ok := socketAddressToAddr(d.Address); ok {
				dns = append(dns, addr)
			}
		}
		out = append(out, AdapterAddress{
			Name:         windows.UTF16PtrToString(cur.FriendlyName),
			Description:  windows.UTF16PtrToString(cur.Description),
			IfIndex:      cur.IfIndex,
			IfType:       cur.IfType,
			OperStatusUp: cur.OperStatus == ifOperStatusUpAdapter,
			DnsServers:   dns,
		})
	}
	return out
}

// socketAddressToAddr maps SocketAddress.IP() (a net.IP allocation) into a
// netip.Addr. We strip IPv4-in-IPv6 prefixes via Unmap so callers can compare
// IPv4 DNS servers byte-for-byte without surprises.
func socketAddressToAddr(sa windows.SocketAddress) (netip.Addr, bool) {
	if sa.Sockaddr == nil || sa.SockaddrLength <= 0 {
		return netip.Addr{}, false
	}
	ip := sa.IP()
	if ip == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
