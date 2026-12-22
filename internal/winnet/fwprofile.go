package winnet

// FirewallProfile is one Windows Firewall profile's inbound policy the way the
// firewall service resolves it: the local store, overridden value by value by
// Group Policy when a policy value exists.
//
// BlockAllInbound is the setting Windows Security shows as "Block all incoming
// connections, including those in the list of allowed apps" (netsh:
// BlockInboundAlways). While it is on, inbound allow rules do not matter for
// interfaces in that profile — which is what turns the pilot's system-stack
// TUN into a TCP black hole (B133): every TCP flow through the TUN reaches
// sing-box as an inbound connection on the adapter, and the shield drops the
// SYN before sing-box sees it, while UDP rides outbound flow state and lives.
type FirewallProfile struct {
	Enabled         bool // the firewall is on for this profile
	BlockAllInbound bool // shield mode: block inbound even for allowed apps
	FromPolicy      bool // BlockAllInbound came from Group Policy, not the local store
}

// fwRegValues carries the raw DWORDs of one profile key; nil = value absent.
type fwRegValues struct {
	enable   *uint64 // EnableFirewall
	blockAll *uint64 // DoNotAllowExceptions
}

// resolveFirewallProfile merges the local and policy stores the way the
// firewall service does: a value present under Group Policy wins, an absent
// policy value falls back to the local store, and an absent local value takes
// the service default (firewall on, allowed apps allowed).
func resolveFirewallProfile(local, policy fwRegValues) FirewallProfile {
	out := FirewallProfile{Enabled: true}
	switch {
	case policy.enable != nil:
		out.Enabled = *policy.enable != 0
	case local.enable != nil:
		out.Enabled = *local.enable != 0
	}
	switch {
	case policy.blockAll != nil:
		out.BlockAllInbound = *policy.blockAll != 0
		out.FromPolicy = true
	case local.blockAll != nil:
		out.BlockAllInbound = *local.blockAll != 0
	}
	return out
}
