package wslintegration

import (
	"net/netip"
	"strings"

	"singbox-watchdog/internal/winnet"
)

// DeriveNet resolves the live WSL2 network facts — the host-side gateway IP and
// the WSL subnet CIDR — from the host adapter + route tables (both already
// exposed natively by internal/winnet, no PowerShell). It:
//   - finds the up "vEthernet (WSL)" adapter to get its interface index;
//   - takes that interface's on-link private IPv4 subnet route (the /20 WSL LAN,
//     skipping /32 host/broadcast routes and the default route);
//   - derives the host gateway as the subnet's first host (WSL2 convention: the
//     host holds .1, e.g. 172.24.160.1 on 172.24.160.0/20).
//
// Returns ok=false when WSL2 networking is not present, so callers stay silent
// on a machine without WSL. Pure over its inputs → unit-tested with fixtures.
func DeriveNet(adapters []winnet.AdapterAddress, routes []winnet.Route) (gateway, subnet string, prefix int, ok bool) {
	idx, found := wslIfIndex(adapters)
	if !found {
		return "", "", 0, false
	}
	for _, r := range routes {
		if r.InterfaceIndex != idx || r.Loopback {
			continue
		}
		pfx, err := netip.ParsePrefix(strings.TrimSpace(r.DestinationPrefix))
		if err != nil || !pfx.Addr().Is4() {
			continue
		}
		bits := pfx.Bits()
		if bits < 8 || bits >= 32 { // skip default (/0-/7), host and broadcast (/32)
			continue
		}
		if !pfx.Addr().IsPrivate() {
			continue
		}
		network := pfx.Masked()
		return network.Addr().Next().String(), network.String(), bits, true
	}
	return "", "", 0, false
}

// wslIfIndex returns the interface index of the up "vEthernet (WSL)" Hyper-V
// adapter (the WSL2 networking marker), matched case-insensitively on the
// adapter Name and Description.
func wslIfIndex(adapters []winnet.AdapterAddress) (uint32, bool) {
	for _, a := range adapters {
		if !a.OperStatusUp {
			continue
		}
		hay := strings.ToLower(a.Name + " " + a.Description)
		if strings.Contains(hay, "vethernet") && strings.Contains(hay, "wsl") {
			return a.IfIndex, true
		}
	}
	return 0, false
}
