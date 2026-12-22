//go:build !windows

package winnet

import "net/netip"

// ResolveNeighbor is a stub on non-Windows; production is Windows-only.
func ResolveNeighbor(ifIndex uint32, addr netip.Addr) (Neighbor, error) {
	return Neighbor{Addr: addr}, ErrUnsupported
}
