package doctor

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	"singbox-watchdog/internal/config"
)

type policyRule struct {
	Index     int
	Outbound  string
	Domains   []domainSuffix
	Prefixes  []netip.Prefix
	Processes []string
	GeoIP     []string
}

type domainSuffix struct {
	Raw  string
	Norm string
}

// checkRoutingPolicy is an auto-mode, observation-only policy lint. It does
// not change generator output and never blocks startup by itself; it points out
// first-match zones where two routing rules can match the same traffic or where
// split-DNS DNS-server via paths disagree with domain routing policy.
func checkRoutingPolicy(cfg *config.Config, profile string) []Finding {
	if cfg == nil || cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		return nil
	}
	var out []Finding
	out = append(out, checkPolicyOutboundProfileRefs(cfg, profile)...)

	rules, parseFindings := buildPolicyRules(cfg.Routing.Rules)
	out = append(out, parseFindings...)
	out = append(out, checkRouteRuleOverlaps(rules)...)
	out = append(out, checkDNSRoutePolicy(cfg, rules)...)
	return out
}

func checkPolicyOutboundProfileRefs(cfg *config.Config, profile string) []Finding {
	if profile == "" {
		return nil
	}
	members, ok := cfg.Profiles[profile]
	if !ok {
		return nil
	}
	active := make(map[string]bool, len(members))
	for _, name := range members {
		active[name] = true
	}
	var out []Finding
	checkRef := func(field, ref string) {
		client, ok := outboundClient(ref)
		if !ok || active[client] {
			return
		}
		out = append(out, Finding{
			Level:  LevelWarn,
			Field:  field,
			Client: client,
			Message: fmt.Sprintf(
				"%s references %q, but that client is not in active profile %q; generated route may point at a missing outbound",
				field, client, profile),
			Suggestion: fmt.Sprintf("add %q to profiles.%s or route this policy through a client in the active profile", client, profile),
		})
	}
	checkRef("routing.default", cfg.Routing.Default)
	for i, r := range cfg.Routing.Rules {
		checkRef(fmt.Sprintf("routing.rules[%d].outbound", i), r.Outbound)
	}
	for i, s := range cfg.DNS.Servers {
		checkRef(fmt.Sprintf("dns.servers[%d].via", i), s.Detour)
	}
	return out
}

func buildPolicyRules(src []config.RouteRule) ([]policyRule, []Finding) {
	rules := make([]policyRule, 0, len(src))
	var findings []Finding
	for i, r := range src {
		pr := policyRule{
			Index:     i,
			Outbound:  strings.TrimSpace(r.Outbound),
			Domains:   normalizeDomainSuffixes(r.Match.DomainSuffix),
			Processes: normalizeStringSet(r.Match.ProcessName),
			GeoIP:     normalizeStringSet(r.Match.GeoIP),
		}
		for j, raw := range r.Match.IPCidr {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(raw))
			if err != nil {
				findings = append(findings, Finding{
					Level:      LevelWarn,
					Field:      fmt.Sprintf("routing.rules[%d].match.ip_cidr[%d]", i, j),
					Message:    fmt.Sprintf("ip_cidr %q is not a valid CIDR prefix: %v", raw, err),
					Suggestion: "fix the CIDR notation; invalid prefixes cannot be compared for policy overlap",
				})
				continue
			}
			pr.Prefixes = append(pr.Prefixes, prefix.Masked())
		}
		rules = append(rules, pr)
	}
	return rules, findings
}

func checkRouteRuleOverlaps(rules []policyRule) []Finding {
	var out []Finding
	// B7: the generic partial-overlap case fires pairwise and floods the
	// doctor (rules[5] vs [0], [2], [3] = three near-identical lines). It is
	// collected per LATER rule and emitted as one aggregated finding below;
	// the rarer duplicate/shadowed/narrower cases stay per-pair — each names
	// a specific actionable relationship.
	partials := map[int][]policyRule{}
	for i := 0; i < len(rules); i++ {
		for j := i + 1; j < len(rules); j++ {
			a, b := rules[i], rules[j]
			if sameOutbound(a.Outbound, b.Outbound) || !rulesOverlap(a, b) {
				continue
			}
			aContainsB := ruleContains(a, b)
			bContainsA := ruleContains(b, a)
			switch {
			case aContainsB && bContainsA:
				out = append(out, Finding{
					Level: LevelWarn,
					Field: fmt.Sprintf("routing.rules[%d].match", b.Index),
					Message: fmt.Sprintf(
						"routing.rules[%d] and routing.rules[%d] describe the same match zone but route to different outbounds (%s vs %s); the first rule wins",
						a.Index, b.Index, a.Outbound, b.Outbound),
					Suggestion: "remove the duplicate rule or route both entries through the same outbound",
				})
			case aContainsB:
				out = append(out, Finding{
					Level: LevelWarn,
					Field: fmt.Sprintf("routing.rules[%d].match", b.Index),
					Message: fmt.Sprintf(
						"routing.rules[%d] is broader than routing.rules[%d] and appears first; traffic in the narrower zone uses %s, so %s is shadowed",
						a.Index, b.Index, a.Outbound, b.Outbound),
					Suggestion: fmt.Sprintf("move routing.rules[%d] above routing.rules[%d], or route both zones through the same outbound", b.Index, a.Index),
				})
			case bContainsA:
				out = append(out, Finding{
					Level: LevelInfo,
					Field: fmt.Sprintf("routing.rules[%d].match", a.Index),
					Message: fmt.Sprintf(
						"routing.rules[%d] is a narrower exception before broader routing.rules[%d] (%s before %s)",
						a.Index, b.Index, a.Outbound, b.Outbound),
					Suggestion: "this is OK when intentional; keep the narrower exception before the broader rule",
				})
			default:
				partials[b.Index] = append(partials[b.Index], a)
			}
		}
	}

	indices := make([]int, 0, len(partials))
	for idx := range partials {
		indices = append(indices, idx)
	}
	sort.Ints(indices)
	for _, idx := range indices {
		earlier := partials[idx]
		refs := make([]string, 0, len(earlier))
		outbounds := make([]string, 0, len(earlier))
		seenOutbound := map[string]bool{}
		var own string
		for _, a := range earlier {
			refs = append(refs, fmt.Sprintf("routing.rules[%d]", a.Index))
			if !seenOutbound[a.Outbound] {
				seenOutbound[a.Outbound] = true
				outbounds = append(outbounds, a.Outbound)
			}
		}
		// All collected pairs share the same later rule; find its outbound
		// from any pair partner list — partials are keyed by b.Index, so look
		// it up via the rules slice.
		for _, r := range rules {
			if r.Index == idx {
				own = r.Outbound
				break
			}
		}
		out = append(out, Finding{
			Level: LevelWarn,
			Field: fmt.Sprintf("routing.rules[%d].match", idx),
			Message: fmt.Sprintf(
				"routing.rules[%d] (%s) partially overlaps earlier %s routing to %s; the first matching rule wins",
				idx, own, strings.Join(refs, ", "), strings.Join(outbounds, ", ")),
			Suggestion: "split the overlapping zone into an explicit earlier rule, or make the rules use the same outbound",
		})
	}
	return out
}

func checkDNSRoutePolicy(cfg *config.Config, routeRules []policyRule) []Finding {
	if len(cfg.DNS.Rules) == 0 || len(routeRules) == 0 {
		return nil
	}
	servers := make(map[string]config.DNSServer, len(cfg.DNS.Servers))
	for _, s := range cfg.DNS.Servers {
		servers[s.Tag] = s
	}
	var out []Finding
	for dnsIndex, dnsRule := range cfg.DNS.Rules {
		dnsDomains := normalizeDomainSuffixes(dnsRule.DomainSuffix)
		if len(dnsDomains) == 0 {
			continue
		}
		server, ok := servers[dnsRule.Server]
		if !ok {
			continue
		}
		for _, routeRule := range routeRules {
			if len(routeRule.Domains) == 0 || !domainsIntersect(dnsDomains, routeRule.Domains) {
				continue
			}
			switch {
			case server.Detour != "" && !sameOutbound(server.Detour, routeRule.Outbound):
				out = append(out, Finding{
					Level: LevelWarn,
					Field: fmt.Sprintf("dns.rules[%d].server", dnsIndex),
					Message: fmt.Sprintf(
						"dns.rules[%d] overlaps routing.rules[%d], but DNS server %q uses via %s while traffic routes via %s",
						dnsIndex, routeRule.Index, server.Tag, server.Detour, routeRule.Outbound),
					Suggestion: "align dns.servers[].via with the overlapping route outbound, or split the DNS suffix into a separate server",
				})
			case server.Detour == "" && strings.HasPrefix(routeRule.Outbound, "via:"):
				out = append(out, Finding{
					Level: LevelInfo,
					Field: fmt.Sprintf("dns.rules[%d].server", dnsIndex),
					Message: fmt.Sprintf(
						"dns.rules[%d] overlaps routing.rules[%d], but DNS server %q has no explicit via while traffic routes via %s",
						dnsIndex, routeRule.Index, server.Tag, routeRule.Outbound),
					Suggestion: fmt.Sprintf("set dns.servers[%q].via to %s if this split-DNS zone must resolve through the same VPN", server.Tag, yamlViaValue(routeRule.Outbound)),
				})
			}
		}
	}
	return out
}

func yamlViaValue(ref string) string {
	ref = strings.TrimSpace(ref)
	if strings.HasPrefix(ref, "via:") {
		return strings.TrimSpace(strings.TrimPrefix(ref, "via:"))
	}
	return ref
}

func rulesOverlap(a, b policyRule) bool {
	return domainsDimensionIntersects(a.Domains, b.Domains) &&
		prefixesDimensionIntersects(a.Prefixes, b.Prefixes) &&
		stringDimensionIntersects(a.Processes, b.Processes) &&
		stringDimensionIntersects(a.GeoIP, b.GeoIP)
}

func ruleContains(a, b policyRule) bool {
	return domainsDimensionContains(a.Domains, b.Domains) &&
		prefixesDimensionContains(a.Prefixes, b.Prefixes) &&
		stringDimensionContains(a.Processes, b.Processes) &&
		stringDimensionContains(a.GeoIP, b.GeoIP)
}

func domainsDimensionIntersects(a, b []domainSuffix) bool {
	return len(a) == 0 || len(b) == 0 || domainsIntersect(a, b)
}

func domainsIntersect(a, b []domainSuffix) bool {
	for _, left := range a {
		for _, right := range b {
			if domainSuffixesOverlap(left.Norm, right.Norm) {
				return true
			}
		}
	}
	return false
}

func domainsDimensionContains(a, b []domainSuffix) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	for _, right := range b {
		covered := false
		for _, left := range a {
			if domainSuffixContains(left.Norm, right.Norm) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func prefixesDimensionIntersects(a, b []netip.Prefix) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	for _, left := range a {
		for _, right := range b {
			if left.Overlaps(right) {
				return true
			}
		}
	}
	return false
}

func prefixesDimensionContains(a, b []netip.Prefix) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	for _, right := range b {
		covered := false
		for _, left := range a {
			if prefixContains(left, right) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func stringDimensionIntersects(a, b []string) bool {
	if len(a) == 0 || len(b) == 0 {
		return true
	}
	set := make(map[string]bool, len(a))
	for _, v := range a {
		set[v] = true
	}
	for _, v := range b {
		if set[v] {
			return true
		}
	}
	return false
}

func stringDimensionContains(a, b []string) bool {
	if len(a) == 0 {
		return true
	}
	if len(b) == 0 {
		return false
	}
	set := make(map[string]bool, len(a))
	for _, v := range a {
		set[v] = true
	}
	for _, v := range b {
		if !set[v] {
			return false
		}
	}
	return true
}

func prefixContains(a, b netip.Prefix) bool {
	return a.Addr().Is4() == b.Addr().Is4() && a.Bits() <= b.Bits() && a.Contains(b.Addr())
}

func domainSuffixesOverlap(a, b string) bool {
	return domainSuffixContains(a, b) || domainSuffixContains(b, a)
}

func domainSuffixContains(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.HasSuffix(b, "."+a)
}

func normalizeDomainSuffixes(values []string) []domainSuffix {
	out := make([]domainSuffix, 0, len(values))
	seen := map[string]bool{}
	for _, raw := range values {
		norm := normalizeDomainSuffix(raw)
		if norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, domainSuffix{Raw: raw, Norm: norm})
	}
	return out
}

func normalizeDomainSuffix(raw string) string {
	v := strings.ToLower(strings.TrimSpace(raw))
	v = strings.TrimPrefix(v, "*.")
	v = strings.TrimPrefix(v, ".")
	v = strings.TrimSuffix(v, ".")
	return v
}

func normalizeStringSet(values []string) []string {
	out := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, raw := range values {
		v := strings.ToLower(strings.TrimSpace(raw))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func sameOutbound(a, b string) bool {
	return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

func outboundClient(ref string) (string, bool) {
	ref = strings.TrimSpace(ref)
	if !strings.HasPrefix(ref, "via:") {
		return "", false
	}
	name := strings.TrimSpace(strings.TrimPrefix(ref, "via:"))
	return name, name != ""
}
