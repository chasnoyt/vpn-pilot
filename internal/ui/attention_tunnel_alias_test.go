package ui

import (
	"testing"

	"singbox-watchdog/internal/events"
)

// CTA selection for route-ownership alerts must be client-type-aware:
// "turn off TUN; keep proxy ON" is proxy-self-tun advice and is nonsense for a
// type=tunnel client (Cisco/OpenVPN have no proxy mode to keep).
func TestRuntimeAttentionAlias_TunnelClientRouteOwnership(t *testing.T) {
	v6 := events.ConfigFinding{
		Level:   1,
		Field:   "routes.default",
		Client:  "ac-corp",
		Message: `IPv6 default route is owned by "Ethernet 2" — IPv6-capable traffic exits via "ac-corp", bypassing Pilot policy (Pilot TUN has no IPv6)`,
	}
	if got := runtimeAttentionAlias(v6, "ac-corp", true); got != "ac-corp: disable IPv6 on its adapter (or accept the bypass)" {
		t.Errorf("tunnel+IPv6 alias = %q", got)
	}

	v4 := events.ConfigFinding{
		Level:   1,
		Field:   "routes.default",
		Client:  "ac-corp",
		Message: `IPv4 Pilot route MISSING — "Ethernet 2" captured the default route before Pilot started`,
	}
	if got := runtimeAttentionAlias(v4, "ac-corp", true); got != "ac-corp: restart routing owner [o] to re-install routes" {
		t.Errorf("tunnel+IPv4 alias = %q", got)
	}

	// Proxy-self-tun clients keep the original CTA.
	if got := runtimeAttentionAlias(v4, "karing", false); got != "karing: turn off TUN; keep proxy ON" {
		t.Errorf("proxy client alias regressed: %q", got)
	}
}

// The generic haystack-"tun" fallback must not hand a tunnel client the
// proxy-mode CTA either.
func TestRuntimeAttentionAlias_TunFallbackSkipsTunnelClients(t *testing.T) {
	alert := events.ConfigFinding{Level: 1, Field: "runtime.other", Message: "competing TUN adapter active"}
	if got := runtimeAttentionAlias(alert, "ac-corp", true); got != "ac-corp: runtime action needed" {
		t.Errorf("tunnel client via tun-fallback = %q, want target-generic", got)
	}
	if got := runtimeAttentionAlias(alert, "karing", false); got != "karing: turn off TUN; keep proxy ON" {
		t.Errorf("proxy client via tun-fallback regressed: %q", got)
	}
}
