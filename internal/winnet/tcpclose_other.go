//go:build !windows

package winnet

import "net/netip"

// CloseTCPConnection is a stub on non-Windows; production is Windows-only.
func CloseTCPConnection(local, remote netip.AddrPort) error {
	return ErrUnsupported
}
