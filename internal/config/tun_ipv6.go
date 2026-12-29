package config

import (
	"fmt"
	"net/netip"
	"strings"
)

// TUNCarriesIPv6 reports whether sing-box's TUN takes the host's IPv6 traffic, so
// that a public IPv6 address seen from here is no leak and a missing IPv6 route
// is worth re-installing. The generated TUN is IPv4-only; the user opts in with
//
//   - a tun entry in singbox.overrides.extra_inbounds that has an IPv6 address, or
//   - a patch that gives the generated TUN an IPv6 address, together with an IPv6
//     prefix in singbox.tun_route_address — the address alone routes nothing.
//
// Best effort: a manual sing-box JSON is not inspected.
func (c *Config) TUNCarriesIPv6() bool {
	if c == nil {
		return false
	}
	for _, in := range c.SingBox.Overrides.ExtraInbounds {
		if t, _ := in["type"].(string); t == "tun" && (hasIPv6(in["inet6_address"]) || hasIPv6(in["address"])) {
			return true
		}
	}
	routed := false
	for _, prefix := range c.SingBox.TUNRouteAddress {
		routed = routed || hasIPv6(prefix)
	}
	if !routed {
		return false
	}
	for _, p := range c.SingBox.Overrides.Patches {
		// /inbounds/<n>/address, with or without an element index.
		seg := strings.Split(strings.TrimPrefix(p.Path, "/"), "/")
		if p.Op != "remove" && len(seg) >= 3 && seg[0] == "inbounds" && seg[2] == "address" && hasIPv6(p.Value) {
			return true
		}
	}
	return false
}

// hasIPv6 reports whether v, a string or a list of them, holds an IPv6 address or
// prefix.
func hasIPv6(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case []any:
		for _, item := range v {
			if hasIPv6(item) {
				return true
			}
		}
		return false
	case []string:
		for _, item := range v {
			if hasIPv6(item) {
				return true
			}
		}
		return false
	}
	s := strings.TrimSpace(fmt.Sprint(v))
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Addr().Is6()
	}
	a, err := netip.ParseAddr(s)
	return err == nil && a.Is6()
}
