package winnet

import "net/netip"

// AdapterAddress is the slim subset of IP_ADAPTER_ADDRESSES fields the
// watchdog reads. FriendlyName is what the user sees in Network Connections;
// Description is the driver-set string ("Wintun Userspace Tunnel", "Realtek
// PCIe GBE Family Controller", "Cisco AnyConnect Virtual Miniport") used by
// the discover package to classify Kind.
//
// IfType is the IANA ifType (RFC 1213): IF_TYPE_SOFTWARE_LOOPBACK = 24,
// IF_TYPE_ETHERNET_CSMACD = 6, IF_TYPE_IEEE80211 = 71, IF_TYPE_TUNNEL = 131,
// etc. Mapping back to "physical / TUN / TAP / loopback" lives in discover.
type AdapterAddress struct {
	Name         string
	Description  string
	IfIndex      uint32
	IfType       uint32
	OperStatusUp bool
	DnsServers   []netip.Addr
}
