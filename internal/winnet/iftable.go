// Package winnet wraps Windows native networking APIs (iphlpapi, dnsapi,
// winhttp) so the watchdog hot path does not have to shell out to PowerShell
// for data that lives in WmiPrvSE-backed CIM providers. Each primitive has a
// _windows.go implementation and a _other.go stub returning ErrUnsupported.
package winnet

// IfRow2 is the slim subset of MIB_IF_ROW2 fields the watchdog reads. RX/TX
// counters are cumulative since the adapter (or the OS) was last reset; rate
// is computed by callers as a delta between two samples taken N seconds apart.
//
// IfType is the IANA ifType (RFC 1213): 24 = IF_TYPE_SOFTWARE_LOOPBACK,
// 6 = IF_TYPE_ETHERNET_CSMACD, 71 = IF_TYPE_IEEE80211, etc.
//
// AdminDown distinguishes administrative disable (PowerShell `Status: Disabled`)
// from a merely operationally-down adapter, matching the pre-rewrite contract
// that callers like internal/control/adapters.go rely on.
type IfRow2 struct {
	Alias       string
	Description string
	IfIndex     uint32
	IfType      uint32
	// Luid is InterfaceLuid — the stable kernel identifier used by
	// NotifyIpInterfaceChange events (ipnotify.Event.LUID). B83 resolves
	// guarded adapter aliases to LUIDs through this field.
	Luid uint64
	// InterfaceGuid is MIB_IF_ROW2.InterfaceGuid formatted "{...}" upper-case —
	// the adapter identity Network List Manager reports per connection
	// (INetworkConnection::GetAdapterId). AdapterNetworkCategory joins on it to
	// find the firewall profile the adapter's network sits in. (Not
	// MIB_IF_ROW2.NetworkGuid: that is the network compartment, identical for
	// every interface.)
	InterfaceGuid string
	OperStatusUp  bool
	AdminDown     bool
	InOctets      uint64
	OutOctets     uint64
}
