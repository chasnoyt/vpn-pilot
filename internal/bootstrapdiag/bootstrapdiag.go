package bootstrapdiag

import (
	"fmt"
	"net"
	"strings"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/vpnconfig"
)

type Endpoint struct {
	Type    string
	Client  string
	Source  string
	Host    string
	Port    string
	Covered bool
	Match   string
}

func Analyze(cfg *config.Config, profile string, profiles []vpnconfig.Profile) []Endpoint {
	if cfg == nil {
		return nil
	}
	clients := activeBootstrapClients(cfg, profile)
	if len(clients) == 0 {
		return nil
	}
	var out []Endpoint
	seen := map[string]bool{}
	for _, p := range profiles {
		switch strings.ToLower(strings.TrimSpace(p.Type)) {
		case "openvpn":
			client := clients["openvpn"]
			if client == "" {
				continue
			}
			for _, ep := range p.Remotes {
				host := cleanHost(ep.Host)
				if host == "" {
					continue
				}
				key := endpointKey("openvpn", host, ep.Port)
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, endpoint(cfg, "openvpn", client, p.Path, host, strings.TrimSpace(ep.Port)))
			}
		case "anyconnect":
			client := clients["anyconnect"]
			if client == "" {
				continue
			}
			for _, host := range anyConnectBootstrapHosts(p) {
				key := endpointKey("anyconnect", host, "")
				if seen[key] {
					continue
				}
				seen[key] = true
				out = append(out, endpoint(cfg, "anyconnect", client, p.Path, host, ""))
			}
		}
	}
	return out
}

func endpoint(cfg *config.Config, typ, client, source, host, port string) Endpoint {
	match := MatchText(host)
	return Endpoint{
		Type:    typ,
		Client:  client,
		Source:  source,
		Host:    host,
		Port:    port,
		Covered: DirectCovered(cfg, host),
		Match:   match,
	}
}

func activeBootstrapClients(cfg *config.Config, profile string) map[string]string {
	if strings.TrimSpace(profile) == "" {
		profile = cfg.DefaultProfile
	}
	members := cfg.Profiles[profile]
	if cfg.HotProfileSwitch() {
		// Hot profile switching renders one artifact for every profile, so
		// bootstrap coverage (route rules, DNS bypass domains, doctor view)
		// must span the union too.
		members = cfg.ProfileUnion()
	}
	out := map[string]string{}
	for _, name := range members {
		spec, ok := cfg.Clients[name]
		if !ok {
			continue
		}
		switch config.NormalizeKind(spec.Kind) {
		case config.KindOpenVPN:
			if out["openvpn"] == "" {
				out["openvpn"] = name
			}
		case config.KindCisco:
			if out["anyconnect"] == "" {
				out["anyconnect"] = name
			}
		}
	}
	return out
}

func anyConnectBootstrapHosts(p vpnconfig.Profile) []string {
	var hosts []string
	for _, h := range append([]string{}, p.Hosts...) {
		h = cleanHost(h)
		if h == "" {
			continue
		}
		if net.ParseIP(h) != nil || strings.Contains(h, ".") {
			hosts = append(hosts, h)
		}
	}
	for _, d := range p.Domains {
		if d = cleanHost(d); d != "" {
			hosts = append(hosts, d)
		}
	}
	return uniqueStrings(hosts)
}

func DirectCovered(cfg *config.Config, host string) bool {
	host = cleanHost(host)
	if host == "" || cfg == nil {
		return false
	}
	if isDirectOutbound(cfg.Routing.Default) {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ipDirectCovered(cfg, ip)
	}
	return domainDirectCovered(cfg, host)
}

// Covered reports whether a bootstrap host already has an explicit YAML or
// override route policy, regardless of outbound. It intentionally does not
// treat routing.default via:<client>/block as coverage: only direct default is
// safe for bootstrap, while explicit host/domain rules are assumed deliberate.
func Covered(cfg *config.Config, host string) bool {
	host = cleanHost(host)
	if host == "" || cfg == nil {
		return false
	}
	if isDirectOutbound(cfg.Routing.Default) {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ipPolicyCovered(cfg, ip)
	}
	return domainPolicyCovered(cfg, host)
}

func MatchText(host string) string {
	host = cleanHost(host)
	if ip := net.ParseIP(host); ip != nil {
		return fmt.Sprintf(`ip_cidr: ["%s"]`, BootstrapCIDR(ip))
	}
	return fmt.Sprintf(`domain_suffix: ["%s"]`, strings.Trim(host, "."))
}

func Label(ep Endpoint) string {
	if ep.Port == "" {
		return ep.Host
	}
	return ep.Host + ":" + ep.Port
}

func ipDirectCovered(cfg *config.Config, ip net.IP) bool {
	for _, r := range cfg.Routing.Rules {
		if !isDirectOutbound(r.Outbound) {
			continue
		}
		for _, raw := range r.Match.IPCidr {
			if cidrContainsIP(raw, ip) {
				return true
			}
		}
	}
	for _, g := range cfg.AccessGroups {
		if !isDirectOutbound(g.Via) {
			continue
		}
		for _, raw := range g.IPCidrs {
			if cidrContainsIP(raw, ip) {
				return true
			}
		}
	}
	for _, r := range cfg.SingBox.Overrides.ExtraRouteRules {
		if !rawRuleDirect(r) {
			continue
		}
		for _, raw := range rawStrings(r["ip_cidr"]) {
			if cidrContainsIP(raw, ip) {
				return true
			}
		}
	}
	return false
}

func ipPolicyCovered(cfg *config.Config, ip net.IP) bool {
	for _, r := range cfg.Routing.Rules {
		for _, raw := range r.Match.IPCidr {
			if cidrContainsIP(raw, ip) {
				return true
			}
		}
	}
	for _, g := range cfg.AccessGroups {
		for _, raw := range g.IPCidrs {
			if cidrContainsIP(raw, ip) {
				return true
			}
		}
	}
	for _, r := range cfg.SingBox.Overrides.ExtraRouteRules {
		for _, raw := range rawStrings(r["ip_cidr"]) {
			if cidrContainsIP(raw, ip) {
				return true
			}
		}
	}
	return false
}

func domainDirectCovered(cfg *config.Config, host string) bool {
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	for _, r := range cfg.Routing.Rules {
		if !isDirectOutbound(r.Outbound) {
			continue
		}
		for _, suffix := range r.Match.DomainSuffix {
			if domainMatchesSuffix(host, suffix) {
				return true
			}
		}
	}
	for _, g := range cfg.AccessGroups {
		if !isDirectOutbound(g.Via) {
			continue
		}
		for _, suffix := range g.Domains {
			if domainMatchesSuffix(host, suffix) {
				return true
			}
		}
	}
	for _, r := range cfg.SingBox.Overrides.ExtraRouteRules {
		if !rawRuleDirect(r) {
			continue
		}
		for _, suffix := range rawStrings(r["domain_suffix"]) {
			if domainMatchesSuffix(host, suffix) {
				return true
			}
		}
	}
	return false
}

func domainPolicyCovered(cfg *config.Config, host string) bool {
	host = strings.ToLower(strings.Trim(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	for _, r := range cfg.Routing.Rules {
		for _, suffix := range r.Match.DomainSuffix {
			if domainMatchesSuffix(host, suffix) {
				return true
			}
		}
	}
	for _, g := range cfg.AccessGroups {
		for _, suffix := range g.Domains {
			if domainMatchesSuffix(host, suffix) {
				return true
			}
		}
	}
	for _, r := range cfg.SingBox.Overrides.ExtraRouteRules {
		for _, suffix := range rawStrings(r["domain_suffix"]) {
			if domainMatchesSuffix(host, suffix) {
				return true
			}
		}
	}
	return false
}

func rawRuleDirect(rule map[string]any) bool {
	return isDirectOutbound(fmt.Sprint(rule["outbound"]))
}

func rawStrings(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, item := range t {
			if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func isDirectOutbound(out string) bool {
	return strings.EqualFold(strings.TrimSpace(out), "direct")
}

func cidrContainsIP(raw string, ip net.IP) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	if parsed := net.ParseIP(strings.Trim(raw, "[]")); parsed != nil {
		return parsed.Equal(ip)
	}
	_, network, err := net.ParseCIDR(raw)
	return err == nil && network.Contains(ip)
}

func BootstrapCIDR(ip net.IP) string {
	if ip.To4() != nil {
		return ip.String() + "/32"
	}
	return ip.String() + "/128"
}

func domainMatchesSuffix(host, suffix string) bool {
	suffix = strings.ToLower(strings.Trim(strings.TrimSpace(strings.TrimPrefix(suffix, "*.")), "."))
	if suffix == "" {
		return false
	}
	return host == suffix || strings.HasSuffix(host, "."+suffix)
}

func cleanHost(host string) string {
	return strings.Trim(strings.TrimSpace(host), "[]")
}

func endpointKey(typ, host, port string) string {
	return strings.ToLower(typ + "/" + host + "/" + strings.TrimSpace(port))
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		key := strings.ToLower(s)
		if s == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	return out
}
