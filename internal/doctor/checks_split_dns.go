package doctor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sync/errgroup"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/sbgen"
	"singbox-watchdog/internal/tunprobe"
)

const (
	splitDNSField       = "dns.split_dns"
	splitDNSBudget      = 3 * time.Second
	splitDNSConcurrency = 4
)

var splitDNSHostname = regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func checkSplitDNS(cfg *config.Config, sys System) []Finding {
	if cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto || sys.SplitDNSLookup == nil || sys.Adapters == nil {
		return nil
	}
	names := splitDNSNames(cfg)
	if len(names) == 0 || !tunAdapterUp(sys.Adapters(), cfg.SingBox.TUNInterface) {
		return nil
	}
	peer, ok := tunprobe.PeerAddress(sbgen.TUNAddress())
	if !ok {
		return nil
	}
	endpoint := net.JoinHostPort(peer, "53")
	ctx, cancel := context.WithTimeout(context.Background(), splitDNSBudget)
	defer cancel()

	// Query the actual Pilot TUN DNS so the reference includes the running
	// policy's detours, overrides and on-down fallback.
	findings := make([]*Finding, len(names))
	var group errgroup.Group
	group.SetLimit(splitDNSConcurrency)
	for i, name := range names {
		if ctx.Err() != nil {
			break
		}
		group.Go(func() error {
			var windows []netip.Addr
			var windowsErr error
			var lookups sync.WaitGroup
			lookups.Go(func() { windows, windowsErr = sys.SplitDNSLookup(ctx, name, "") })
			pilot, pilotErr := sys.SplitDNSLookup(ctx, name, endpoint)
			lookups.Wait()
			if pilotErr != nil || len(pilot) == 0 {
				return nil
			}
			mismatch := false
			if windowsErr == nil {
				mismatch = splitDNSPublicAnswer(windows, pilot, true) || splitDNSPublicAnswer(windows, pilot, false)
			} else {
				var dnsErr *net.DNSError
				mismatch = errors.As(windowsErr, &dnsErr) && dnsErr.IsNotFound
			}
			if mismatch {
				windowsAnswer := "no address"
				if len(windows) > 0 {
					windowsAnswer = fmt.Sprint(windows)
				}
				findings[i] = &Finding{
					Level:      LevelWarn,
					Field:      splitDNSField,
					Message:    fmt.Sprintf("split-DNS for %q differs. Windows returned %s and Pilot DNS at %s returned %v", name, windowsAnswer, endpoint, pilot),
					Suggestion: "check the effective Windows NRPT rule and adapter DNS for this name",
				}
			}
			return nil
		})
	}
	_ = group.Wait()
	var out []Finding
	for _, finding := range findings {
		if finding != nil {
			out = append(out, *finding)
		}
	}
	return out
}

// Different records from the same address class can be valid load balancing.
// A public-only answer in place of a private-only answer of the same family
// is evidence of different DNS views.
func splitDNSPublicAnswer(windows, pilot []netip.Addr, ipv4 bool) bool {
	hasPrivate := false
	for _, addr := range pilot {
		addr = addr.Unmap()
		if addr.Is4() != ipv4 {
			continue
		}
		if !addr.IsPrivate() {
			return false
		}
		hasPrivate = true
	}
	hasPublic := false
	for _, addr := range windows {
		addr = addr.Unmap()
		if addr.Is4() != ipv4 {
			continue
		}
		if !addr.IsGlobalUnicast() || addr.IsPrivate() {
			return false
		}
		hasPublic = true
	}
	return hasPrivate && hasPublic
}

func splitDNSNames(cfg *config.Config) []string {
	var groupDomains []string
	for _, group := range cfg.AccessGroups {
		if len(group.DNS.Servers) == 0 {
			continue
		}
		for _, raw := range group.Domains {
			// Access groups emit clean domains: the apex matches too.
			domain := strings.Trim(strings.TrimSpace(strings.TrimPrefix(raw, "*.")), ".")
			if domain != "" {
				groupDomains = append(groupDomains, domain)
			}
		}
	}
	slices.Sort(groupDomains)
	if len(cfg.DNS.Rules) == 0 && len(groupDomains) == 0 {
		return nil
	}
	var names []string
	seen := make(map[string]bool)
	add := func(raw string) {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if seen[name] || len(name) > 253 || !splitDNSHostname.MatchString(name) {
			return
		}
		if _, err := netip.ParseAddr(name); err == nil {
			return
		}
		if hasSplitDNSRule(cfg.DNS.Rules, groupDomains, name) {
			seen[name] = true
			names = append(names, name+".")
		}
	}
	for _, raw := range cfg.Probes.Access.Corporate.URLs {
		if u, err := url.Parse(raw); err == nil {
			add(u.Hostname())
		}
	}
	for _, domain := range cfg.Probes.Access.Corporate.Domains {
		add(domain)
	}
	for _, rule := range cfg.NRPT.Rules {
		add(rule.Namespace)
	}
	for _, rule := range cfg.Routing.Rules {
		for _, name := range rule.Match.DomainSuffix {
			add(name)
		}
	}
	for _, rule := range cfg.DNS.Rules {
		for _, name := range rule.DomainSuffix {
			add(name)
		}
	}
	for _, name := range groupDomains {
		add(name)
	}
	return names
}

func hasSplitDNSRule(rules []config.DNSRule, groupDomains []string, name string) bool {
	matches := func(raw string) bool {
		suffix := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if strings.HasPrefix(suffix, ".") {
			return strings.HasSuffix(name, suffix)
		}
		return domainSuffixContains(suffix, name)
	}
	if slices.ContainsFunc(groupDomains, matches) {
		return true
	}
	for _, rule := range rules {
		if len(rule.DomainSuffix) == 0 {
			return false // an earlier catch-all shadows later YAML rules
		}
		if slices.ContainsFunc(rule.DomainSuffix, matches) {
			return true
		}
	}
	return false
}

func liveSplitDNSLookup(ctx context.Context, host, endpoint string) ([]netip.Addr, error) {
	if endpoint == "" {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	var dialed atomic.Bool
	resolver := net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialed.Store(true)
			var dialer net.Dialer
			return dialer.DialContext(ctx, network, endpoint)
		},
	}
	addrs, err := resolver.LookupNetIP(ctx, "ip", host)
	// The Go resolver checks the hosts file before DNS. An answer from that
	// file cannot serve as evidence of what the Pilot peer returned.
	if !dialed.Load() {
		return nil, err
	}
	return addrs, err
}
