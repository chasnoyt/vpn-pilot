package proxyguard

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"

	"singbox-watchdog/internal/config"
)

// Tunnel bootstrap endpoints in the WinINET bypass list (2026-09-03).
//
// singbox.tun_route_exclude_address names the destinations the TUN must not
// capture: the VPN gateways the tunnel clients dial to build their tunnels
// (Cisco AnyConnect's vpn.corp-x.example = 203.0.113.89, OpenVPN's server, ...).
// Routing-level exclusion is not enough for a client that honours the
// WinINET system proxy: with `ProxySettings=Native` AnyConnect opens its SSL
// control channel through 127.0.0.1:3067 whenever the direct attempt fails,
// that socket points at loopback (never at the TUN), and the proxy client
// then dials the corporate gateway through its own exit. Measured 2026-09-03:
// every rekey that fell back to the proxy while Karing was choking ended in
// "entire VPN connection is being re-established", 45 tunnel re-establishes
// in a day, and a CPU storm on each. The domain bypass (*.corp-x.example) did
// not help because AnyConnect connects by IP.
//
// So the guard also appends those endpoints, as WinINET wildcard entries,
// and the doctor reports when they are missing while a loopback proxy is on.

// EndpointBypassPatterns converts singbox.tun_route_exclude_address into
// WinINET bypass entries. Only shapes WinINET's `*` wildcard can express are
// emitted: /32 -> literal, /24 -> `a.b.c.*`, /16 -> `a.b.*`, /8 -> `a.*`;
// other prefix lengths and IPv6 are skipped (silently — the TUN exclude still
// protects them at the routing layer). Sorted and deduplicated.
func EndpointBypassPatterns(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	seen := map[string]bool{}
	for _, raw := range cfg.SingBox.TUNRouteExcludeAddress {
		if p := cidrToBypassPattern(raw); p != "" && !seen[p] {
			seen[p] = true
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// cidrToBypassPattern maps one IPv4 CIDR (or bare address) to a WinINET
// bypass entry; "" when it cannot be expressed.
func cidrToBypassPattern(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "/") {
		if ip := net.ParseIP(raw); ip != nil && ip.To4() != nil {
			return ip.To4().String()
		}
		return ""
	}
	ip, network, err := net.ParseCIDR(raw)
	if err != nil {
		return ""
	}
	v4 := ip.To4()
	if v4 == nil {
		return ""
	}
	ones, _ := network.Mask.Size()
	base := network.IP.To4()
	switch ones {
	case 32:
		return v4.String()
	case 24:
		return fmt.Sprintf("%d.%d.%d.*", base[0], base[1], base[2])
	case 16:
		return fmt.Sprintf("%d.%d.*", base[0], base[1])
	case 8:
		return fmt.Sprintf("%d.*", base[0])
	}
	return ""
}

// EntriesForConfig is the full guarded set: DomainsForConfig (tunnel-bound
// domain suffixes of the profile's routing rules) plus
// EndpointBypassPatterns (tunnel bootstrap endpoints). Sorted, deduplicated,
// nil when empty. run.go feeds this to Acquire / WatchRuntime.
func EntriesForConfig(cfg *config.Config, profile string) []string {
	seen := map[string]bool{}
	for _, e := range DomainsForConfig(cfg, profile) {
		seen[strings.ToLower(e)] = true
	}
	for _, e := range EndpointBypassPatterns(cfg) {
		seen[strings.ToLower(e)] = true
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PatternRepresentative returns one concrete host a bypass pattern would
// match, for coverage checks: a literal maps to itself, `a.b.c.*` to
// `a.b.c.1`, `a.b.*` to `a.b.1.1`, `a.*` to `a.1.1.1`. "" for shapes this
// package does not emit.
func PatternRepresentative(pattern string) string {
	pattern = strings.TrimSpace(pattern)
	if pattern == "" || strings.HasPrefix(pattern, "<") {
		return ""
	}
	if !strings.Contains(pattern, "*") {
		return pattern
	}
	if !strings.HasSuffix(pattern, ".*") {
		return ""
	}
	head := strings.TrimSuffix(pattern, ".*")
	parts := strings.Split(head, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return ""
	}
	for _, p := range parts {
		if p == "" || strings.Contains(p, "*") {
			return ""
		}
	}
	for len(parts) < 4 {
		parts = append(parts, "1")
	}
	return strings.Join(parts, ".")
}

// BypassCovers reports whether host (an IP literal or a hostname) matches an
// entry of the WinINET bypass list `override`, with WinINET's own semantics:
// entries separated by `;` or whitespace, `*` is a wildcard, matching is
// case-insensitive and whole-host. `<local>` (hosts without a dot) and
// `<-loopback>` are tokens, not patterns; neither matches a dotted host, so
// they are ignored here.
func BypassCovers(override, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, entry := range splitOverride(override) {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" || strings.HasPrefix(entry, "<") {
			continue
		}
		if entry == host {
			return true
		}
		if strings.Contains(entry, "*") && globMatch(entry, host) {
			return true
		}
	}
	return false
}

func globMatch(pattern, s string) bool {
	re := "^" + strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*") + "$"
	matched, err := regexp.MatchString(re, s)
	return err == nil && matched
}

// IsLoopbackProxy is the exported form of the guard's own loopback test, so
// the doctor judges "is the system proxy ours" by the same rule the guard
// uses to decide whether to touch the bypass list.
func IsLoopbackProxy(server string) bool {
	return isLoopbackProxy(server)
}
