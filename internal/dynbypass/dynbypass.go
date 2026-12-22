// Package dynbypass provides the data plumbing behind the generator's two
// dynamic destination-bypass rule-sets (sbgen: DNSResolverRuleSetTag,
// ClientEndpointRuleSetTag). Both files replace what used to be process_name
// route rules: in sing-box 1.11.15 a single process rule anywhere in the
// config makes EVERY new connection pay a full socket-table scan before the
// first rule is evaluated (route/route.go:288 + common/process/
// searcher_windows.go — no cache, price grows with table size), which was the
// core of the measured CPU storms. The supervisor therefore learns the
// equivalent facts out-of-band at a low, fixed cadence:
//
//   - resolver list: the IPv4 DNS servers configured on operationally-Up
//     adapters (DHCP moves, VPN-pushed resolvers appear on connect);
//   - client endpoints: remote IPv4 addresses of TCP sockets owned by the
//     active profile's VPN-client executables — the same executable catalog
//     the old process_name bypass carried, so the trust model is unchanged;
//     only the attribution site moved from sing-box's per-flow hot path to a
//     periodic supervisor scan.
//
// This package holds the pure logic (eligibility filters, list merging,
// rule-set body rendering) plus the Windows collectors; the orchestrator owns
// the loop, the files and the logging.
package dynbypass

import (
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
)

// ruleSetBody mirrors the sing-box headless rule-set source format for the
// single shape these files ever hold: exactly one ip_cidr rule, or no rules.
type ruleSetBody struct {
	Version int           `json:"version"`
	Rules   []ruleSetRule `json:"rules"`
}

type ruleSetRule struct {
	IPCIDR []string `json:"ip_cidr,omitempty"`
}

// RenderBody renders the canonical rule-set file body for the given CIDR
// list. Deterministic (sorted) and byte-stable so writers can compare against
// the current file and skip no-op writes — every real write is one fswatch
// reload inside sing-box. RenderBody(nil) is byte-identical to
// sbgen.DynamicBypassRuleSetEmpty (pinned by test).
func RenderBody(cidrs []string) []byte {
	body := ruleSetBody{Version: 1, Rules: []ruleSetRule{}}
	if len(cidrs) > 0 {
		sorted := append([]string(nil), cidrs...)
		sort.Strings(sorted)
		body.Rules = []ruleSetRule{{IPCIDR: sorted}}
	}
	data, err := json.MarshalIndent(body, "", "  ")
	if err != nil {
		// A struct of ints and strings cannot fail to marshal.
		panic(err)
	}
	return append(data, '\n')
}

// ParseCIDRs extracts every ip_cidr entry from a rule-set file body. Returns
// nil for unreadable content — the caller then treats the file as empty and
// rebuilds it from scratch on the next write.
func ParseCIDRs(data []byte) []string {
	var body ruleSetBody
	if err := json.Unmarshal(data, &body); err != nil {
		return nil
	}
	var out []string
	for _, r := range body.Rules {
		out = append(out, r.IPCIDR...)
	}
	return out
}

// NormalizeProcessName lowercases and strips a trailing ".exe" so catalog
// names ("karingService.exe", clientmeta) and Toolhelp32 snapshot names
// ("karingService", winproc — canonical form without the suffix) compare
// equal.
func NormalizeProcessName(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".exe")
}

// privateV4 are destination ranges the endpoint bypass must never learn:
// corp subnets keep their policy routes (10.x → via:ac-corp) and LAN
// destinations keep the user's own rules. Adapter RESOLVERS, by contrast,
// legitimately live in these ranges — EligibleResolver does not apply this
// list.
var privateV4 = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("100.64.0.0/10"), // CGNAT
	netip.MustParsePrefix("192.0.2.0/24"),  // TEST-NET-1 — the DNS-canary address must stay hijackable
}

// baseEligible holds the checks shared by both filters: IPv4 (the pilot TUN
// is v4-only, v6 traffic never traverses it), a real unicast destination, and
// not the TUN's own subnet (its peer DNS is hijacked by a dedicated rule that
// must keep winning).
func baseEligible(addr netip.Addr, tun netip.Prefix) bool {
	addr = addr.Unmap()
	if !addr.IsValid() || !addr.Is4() {
		return false
	}
	if addr.IsLoopback() || addr.IsUnspecified() || addr.IsLinkLocalUnicast() || addr.IsMulticast() {
		return false
	}
	if tun.IsValid() && tun.Contains(addr) {
		return false
	}
	return true
}

// EligibleResolver reports whether addr may enter the DNS-resolver bypass
// list. Private addresses are allowed — LAN gateways and corp resolvers are
// exactly what the list is for.
func EligibleResolver(addr netip.Addr, tun netip.Prefix) bool {
	return baseEligible(addr, tun)
}

// EligibleEndpoint reports whether addr may enter the client-endpoint bypass
// list: public IPv4 unicast only.
func EligibleEndpoint(addr netip.Addr, tun netip.Prefix) bool {
	if !baseEligible(addr, tun) {
		return false
	}
	a := addr.Unmap()
	for _, p := range privateV4 {
		if p.Contains(a) {
			return false
		}
	}
	if a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	return true
}

// EndpointCap bounds the learned-endpoint list. Endpoints are stable VPN
// server addresses; a list anywhere near this size means something is being
// misattributed, and an unbounded direct-bypass list is a policy hole.
const EndpointCap = 512

// MergeEndpoints unions the endpoints already in the file with the ones
// observed this tick (learned endpoints persist — a VPN client that is
// briefly quiet must not lose its bypass, that is what keeps its RECOVERY
// dials direct while fail-closed is armed). Over EndpointCap the freshly
// observed set wins and the oldest-by-sort-order remainder is dropped.
func MergeEndpoints(existing, observed []string) []string {
	set := make(map[string]bool, len(existing)+len(observed))
	for _, c := range existing {
		set[c] = true
	}
	for _, c := range observed {
		set[c] = true
	}
	if len(set) > EndpointCap {
		set = make(map[string]bool, EndpointCap)
		for _, c := range observed {
			if len(set) >= EndpointCap {
				break
			}
			set[c] = true
		}
		sortedExisting := append([]string(nil), existing...)
		sort.Strings(sortedExisting)
		for _, c := range sortedExisting {
			if len(set) >= EndpointCap {
				break
			}
			set[c] = true
		}
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// Endpoint is one attributed observation: a remote address plus the
// normalized name of the local process that owns the socket — kept so the
// supervisor can log WHO caused each learned bypass entry.
type Endpoint struct {
	Addr netip.Addr
	Proc string
}
