//go:build windows

package dynbypass

import (
	"fmt"
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ifOperStatusUp mirrors IF_OPER_STATUS IfOperStatusUp (ifdef.h). Inlined so
// this file does not depend on the constant being exported by x/sys.
const ifOperStatusUp = 1

// CollectResolvers returns the IPv4 DNS resolver addresses configured on
// every operationally-Up adapter, duplicates included (the caller dedups
// through its set/render pipeline). Down adapters are skipped on purpose:
// their stale resolver entries are exactly what dnscleanup exists to remove,
// and bypassing traffic toward them would resurrect dead servers in the
// routing plane.
func CollectResolvers() ([]netip.Addr, error) {
	const flags = windows.GAA_FLAG_SKIP_ANYCAST |
		windows.GAA_FLAG_SKIP_MULTICAST |
		windows.GAA_FLAG_SKIP_UNICAST |
		windows.GAA_FLAG_SKIP_FRIENDLY_NAME

	size := uint32(16 * 1024)
	var first *windows.IpAdapterAddresses
	for attempt := 0; ; attempt++ {
		buf := make([]byte, size)
		first = (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, first, &size)
		if err == nil {
			break
		}
		// ERROR_BUFFER_OVERFLOW updates size to the required byte count.
		if err == windows.ERROR_BUFFER_OVERFLOW && attempt < 3 {
			continue
		}
		return nil, fmt.Errorf("GetAdaptersAddresses: %w", err)
	}

	var out []netip.Addr
	for aa := first; aa != nil; aa = aa.Next {
		if aa.OperStatus != ifOperStatusUp {
			continue
		}
		for dns := aa.FirstDnsServerAddress; dns != nil; dns = dns.Next {
			ip := dns.Address.IP()
			if ip == nil {
				continue
			}
			if a, ok := netip.AddrFromSlice(ip); ok {
				out = append(out, a.Unmap())
			}
		}
	}
	return out, nil
}
