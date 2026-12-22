package winnet

import "net/netip"

// Route is the slim subset of MIB_IPFORWARD_ROW2 fields the watchdog reads.
// DestinationPrefix is rendered "<addr>/<prefix>" exactly the way PowerShell
// `Get-NetRoute` shows it, so downstream string comparisons (e.g. matching
// "0.0.0.0/0") keep working without re-parsing.
type Route struct {
	DestinationPrefix string
	NextHop           netip.Addr
	InterfaceIndex    uint32
	RouteMetric       uint32
	Loopback          bool
}

// IPInterface is the slim subset of MIB_IPINTERFACE_ROW the watchdog reads.
// AddressFamily is the PowerShell-compatible "IPv4" / "IPv6" string.
type IPInterface struct {
	InterfaceIndex  uint32
	AddressFamily   string
	InterfaceMetric uint32
	AutomaticMetric bool
	Connected       bool
}
