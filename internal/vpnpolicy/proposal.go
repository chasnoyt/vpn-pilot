package vpnpolicy

import (
	"strings"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/vpnconfig"
)

// AccessGroupProposal converts read-only VPN client configuration hints into
// a high-level access group. It does not write config.yaml and never reads
// credentials; callers decide whether and when to persist the proposal.
type AccessGroupProposal struct {
	Name  string
	Group config.AccessGroup
}

func BuildAccessGroupProposal(name, via string, profiles []vpnconfig.Profile) (AccessGroupProposal, bool) {
	name = strings.TrimSpace(name)
	via = strings.TrimSpace(via)
	if name == "" || via == "" {
		return AccessGroupProposal{}, false
	}
	var domains, cidrs, dns []string
	for _, p := range profiles {
		domains = append(domains, p.Domains...)
		cidrs = append(cidrs, p.Routes...)
		dns = append(dns, p.DNS...)
	}
	domains = uniqueCleanDomains(domains)
	cidrs = uniqueCleanStrings(cidrs)
	dns = uniqueCleanStrings(dns)
	if len(domains)+len(cidrs)+len(dns) == 0 {
		return AccessGroupProposal{}, false
	}
	return AccessGroupProposal{
		Name: name,
		Group: config.AccessGroup{
			Via:     via,
			Domains: domains,
			IPCidrs: cidrs,
			DNS: config.AccessGroupDNS{
				Servers: dns,
			},
		},
	}, true
}

func uniqueCleanDomains(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, d := range in {
		d = strings.TrimSpace(strings.TrimPrefix(d, "*."))
		d = strings.Trim(d, ".")
		key := strings.ToLower(d)
		if d == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, d)
	}
	return out
}

func uniqueCleanStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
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
