// Package sbgen generates a deterministic sing-box configuration JSON from
// a watchdog YAML config. Used in auto config mode; manual config mode bypasses it.
//
// Pipeline: Build → applyOverrides → Render → []byte. Output is byte-stable
// for unchanged input (sorted map keys, no incidental whitespace), so a
// `diff` on sing-box.effective.json after a sing-box restart points to a
// real YAML change.
//
// Failure surface: any error here propagates to the orchestrator as
// Event{Kind: ConfigError} and puts the sing-box activator in
// StateConfigError — sing-box does not start.
package sbgen

import (
	"fmt"
	"net"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"singbox-watchdog/internal/bootstrapdiag"
	"singbox-watchdog/internal/clientmeta"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/vpnconfig"
)

// Default TUN inbound shape — kept minimal; users tune via overrides.
const (
	defaultTUNMTU         = 9000
	defaultTUNStack       = "system"
	defaultTUNAutoRoute   = true
	defaultTUNStrictRoute = true
)

// EffectiveTUNStack is the `stack` the generator emits for cfg: the
// singbox.tun_stack knob when set, else the generator default. Exported so the
// doctor reasons about the same value the TUN actually runs with — only the
// `system` stack hands TCP flows to sing-box through an inbound connection on
// the TUN adapter (Windows Firewall applies), gvisor/mixed keep TCP in-process.
func EffectiveTUNStack(cfg *config.Config) string {
	if cfg != nil && cfg.SingBox.TUNStack != "" {
		return cfg.SingBox.TUNStack
	}
	return defaultTUNStack
}

// defaultTUNAddress is the LAN-private CIDR sing-box assigns to its TUN
// interface so it owns a real layer-3 endpoint for return traffic. The exact
// value is irrelevant as long as it does not clash with the user's LAN; we
// pick a /30 from RFC 1918's 172.19/16 corner that is rarely used in the
// wild. Override via singbox.overrides.patches if it conflicts.
var defaultTUNAddress = []string{"172.19.0.1/30"}

// TUNAddress exposes that block to callers that must address the tunnel itself
// rather than something behind it — today internal/tunprobe, which dials the
// TUN's own peer address to find out whether packets reach sing-box through the
// TUN at all (B133). Exported as a function so the generator keeps the single
// source of truth: a probe with its own copy of this constant would silently
// aim at the wrong address the day the block moves.
//
// A user who relocates the block through singbox.overrides.patches is not
// covered — the patch is applied to the rendered JSON, not here. That is
// deliberate rather than unhandled: the probe treats an unanswered address as
// "nothing to say" instead of raising a finding, so a stale target degrades to
// silence, never to a false alarm.
func TUNAddress() string { return defaultTUNAddress[0] }

// defaultTUNRouteAddress emits IPv4 split-default routes. On Windows this lets
// sing-box win against competing 0.0.0.0/0 VPN defaults without mutating routes
// after startup.
var defaultTUNRouteAddress = []string{"0.0.0.0/1", "128.0.0.0/1"}

// dnsStormGuardProcesses named the process-based DNS storm guard's targets.
// The guard itself is gone (no process rules are emitted any more — see the
// DNSResolverRuleSetTag comment), but the list is kept so applyOverrides can
// recognise and drop stale copies of the old rule that user patches or
// round-tripped configs may still carry.
var dnsStormGuardProcesses = []string{"svchost.exe", "dnscache.exe"}

// tagDirect / tagBlock are the universal pass-through outbound tags emitted
// alongside the per-client outbounds. Routing rules and route.final reference
// them with the literal strings "direct" and "block".
const (
	tagDirect = "direct"
	tagBlock  = "block"
	tagDNS    = "dns-out"
)

// EgressSelectorTag is the hot profile-switch selector outbound tag. When
// singbox.profile_switch is `hot`, Build wires route.final to this selector
// and the supervisor flips its active outbound through the clash_api
// (PUT /proxies/pilot-egress) instead of restarting sing-box.
const EgressSelectorTag = "pilot-egress"

// FailClosedSelectorPrefix namespaces the per-client fail-closed selectors
// (routing.on_client_down: block). One selector per client, over
// [<client>, block], default <client>: while the client's routing surface is
// up the selector is transparent, and the supervisor flips it to `block` for
// as long as the surface is down — so traffic rejects instead of dialling a
// dead port/adapter, and never leaves policy through some other path.
const FailClosedSelectorPrefix = "pilot-via-"

// FailClosedSelectorTag is the selector guarding one client's routes. Every
// `via:<client>` reference (route rules, access groups, DNS detours,
// route.final) resolves to this tag when fail-closed routing is on.
func FailClosedSelectorTag(client string) string { return FailClosedSelectorPrefix + client }

// FailClosedDownMember is the selector member a client's routes use while the
// client is confirmed down: the resolved clients.<name>.on_down.outbound when
// one is configured (a fallback policy exit — another client's own selector or
// an extra outbound), otherwise the universal `block` outbound. Validation has
// already refused `direct`, `block` and self-references, so an unresolvable
// reference here is a programming error and degrades to block, never to a
// dial into nothing.
func FailClosedDownMember(cfg *config.Config, client string) string {
	if cfg == nil || !cfg.FailClosedOnClientDown() {
		return tagBlock
	}
	ref := cfg.Clients[client].OnDown.Outbound
	if ref == "" {
		return tagBlock
	}
	tag, err := mapOutboundRef(cfg, ref)
	if err != nil || tag == tagDirect || tag == FailClosedSelectorTag(client) {
		return tagBlock
	}
	return tag
}

// Fail-closed reject escalation (routing.on_client_down: block). The selector
// flip alone rejects through the legacy `block` OUTBOUND, whose DialContext
// returns EPERM only after the TUN stack has already completed the client's
// TCP handshake — every app on the box sees connect-success-then-reset,
// treats the network as alive, and retries at full speed for the whole
// outage (measured 100-190 rejects/min sustained for 5-30 min). The
// action-based `reject` RULE is different in two load-bearing ways: it fires
// at route time, and sing-box 1.11's reject action carries a built-in flood
// valve — more than 50 rejections in 30s degrade to silent drops, so retry
// loops fall back to their own SYN/app timeouts instead of spinning.
//
// sbgen therefore emits, only in fail-closed mode:
//   - a local rule-set (FailClosedRuleSetTag) whose file the supervisor
//     rewrites between “match nothing” and “match every IP destination”
//     (sing-box fswatches local rule-set files — no restart, no clash_api
//     write);
//   - a terminal route rule {rule_set, action: reject} placed after every
//     other rule, so when armed it catches exactly the traffic that would
//     have fallen through to route.final — the default egress residue that
//     produced the storm — and nothing that an earlier rule already routed.
//
// Deliberately IP-only when armed: connections with a domain destination
// (the loopback HTTP bridge's CONNECT consumers) keep hitting the selector's
// instant `block` error instead of hanging — local tooling wants fast
// failure, the TUN's retry ecosystem wants pacing.
const (
	// FailClosedRuleSetTag names the supervisor-armed rule-set.
	FailClosedRuleSetTag = "pilot-fail-closed"
	// FailClosedRuleSetFileName is the rule-set file kept next to
	// sing-box.effective.json (same generated-artifact directory, same
	// ownership rules: the supervisor writes it, nobody else should).
	FailClosedRuleSetFileName = "pilot-fail-closed.rules.json"

	// FailClosedDNSRuleSetTag / FileName are the DNS twin of the pair above.
	// The route-layer drop never sees DNS: queries are hijacked at
	// route.rules[0..2] into dns-out, and the DNS module's DoH detour rides
	// the per-client selector — so while the default egress is down every
	// lookup fails instantly (EPERM → SERVFAIL) and apps retry resolution
	// unpaced, a storm one layer above the one the route drop paces
	// (measured 2026-08-30 18:40: "operation not permitted" DNS failures
	// throughout the armed minute). The armed DNS rule-set feeds a terminal
	// {action: reject, method: drop} dns rule: sing-box silently swallows
	// the query (route_dns.go returns tun.ErrDrop), the resolver waits out
	// its own timeout, and the retry loop is paced by the client instead of
	// spinning on instant failures.
	FailClosedDNSRuleSetTag      = "pilot-fail-closed-dns"
	FailClosedDNSRuleSetFileName = "pilot-fail-closed-dns.rules.json"
)

// FailClosedRuleSetDisarmed / FailClosedRuleSetArmed are the two exact file
// bodies the supervisor toggles between. Package-level so the generator
// (initial materialisation), the orchestrator guard (runtime flips) and the
// tests all agree byte-for-byte — content drift here would make the guard
// rewrite the file every tick and spam fswatch reloads.
var (
	FailClosedRuleSetDisarmed = []byte("{\n  \"version\": 1,\n  \"rules\": []\n}\n")
	FailClosedRuleSetArmed    = []byte("{\n  \"version\": 1,\n  \"rules\": [\n    {\n      \"ip_cidr\": [\"0.0.0.0/0\", \"::/0\"]\n    }\n  ]\n}\n")

	// The armed DNS body matches every query via an inverted never-matching
	// domain (headless rules have no bare catch-all): "anything whose QNAME
	// is not this reserved .invalid name" — which is everything. Specific
	// dns.rules (corp resolvers over their own still-up clients) sort BEFORE
	// the terminal drop rule and keep answering while armed.
	FailClosedDNSRuleSetDisarmed = []byte("{\n  \"version\": 1,\n  \"rules\": []\n}\n")
	FailClosedDNSRuleSetArmed    = []byte("{\n  \"version\": 1,\n  \"rules\": [\n    {\n      \"domain\": [\"disarmed.pilot-fail-closed.invalid\"],\n      \"invert\": true\n    }\n  ]\n}\n")
)

// FailClosedRuleSetPath resolves the rule-set file location from the
// effective-JSON path so writer (supervisor) and reader (sing-box, which
// inherits the supervisor's working directory) agree whether the path is
// relative or absolute. Forward slashes keep the rendered JSON readable;
// Windows APIs accept them.
func FailClosedRuleSetPath(cfg *config.Config) string {
	return filepath.ToSlash(filepath.Join(filepath.Dir(cfg.SingBox.EffectivePath), FailClosedRuleSetFileName))
}

// FailClosedDNSRuleSetPath is the DNS twin of FailClosedRuleSetPath.
func FailClosedDNSRuleSetPath(cfg *config.Config) string {
	return filepath.ToSlash(filepath.Join(filepath.Dir(cfg.SingBox.EffectivePath), FailClosedDNSRuleSetFileName))
}

// Per-client DNS fallback (clients.<name>.on_down.dns). The selector flip
// alone cannot save split-DNS: a dns.servers entry reached via the client
// rides the same selector, so after a fallback flip its queries leave through
// the fallback exit toward a resolver only the dead tunnel could reach (a
// corp resolver on a private subnet) and time out. sbgen therefore emits, for
// each client with on_down.dns, a local rule-set (FailClosedDNSFallbackRuleSetTag)
// plus a dns rule {rule_set, server: on_down.dns} AHEAD of every user dns
// rule. Disarmed, the set matches nothing and the user rules answer as usual;
// armed (the guard writes it in lockstep with the selector flip) it carries
// every domain_suffix the user rules bind to servers via that client, so those
// names resolve through the fallback server for the outage and the original
// rules take over again on the first Up.
const (
	FailClosedDNSFallbackRuleSetPrefix  = "pilot-dnsfb-"
	failClosedDNSFallbackRuleSetFileExt = ".rules.json"
)

// FailClosedDNSFallbackRuleSetTag names one client's DNS fallback rule-set.
func FailClosedDNSFallbackRuleSetTag(client string) string {
	return FailClosedDNSFallbackRuleSetPrefix + client
}

// FailClosedDNSFallbackRuleSetPath mirrors FailClosedDNSRuleSetPath for one
// client's fallback file: same directory, same writer/reader contract.
func FailClosedDNSFallbackRuleSetPath(cfg *config.Config, client string) string {
	return filepath.ToSlash(filepath.Join(filepath.Dir(cfg.SingBox.EffectivePath),
		FailClosedDNSFallbackRuleSetTag(client)+failClosedDNSFallbackRuleSetFileExt))
}

// FailClosedDNSFallbackRuleSetDisarmed is the match-nothing body every
// fallback set starts (and rests) in — byte-identical to the other disarmed
// bodies so the writers' compare-before-write stays exact.
var FailClosedDNSFallbackRuleSetDisarmed = []byte("{\n  \"version\": 1,\n  \"rules\": []\n}\n")

// FailClosedDNSFallbackClients lists, sorted, the clients whose on_down names
// a fallback DNS server — the set of fallback rule-sets sbgen emits and the
// guard maintains. Fail-closed mode off → none.
func FailClosedDNSFallbackClients(cfg *config.Config) []string {
	if cfg == nil || !cfg.FailClosedOnClientDown() {
		return nil
	}
	var out []string
	for name, spec := range cfg.Clients {
		if spec.OnDown.DNS != "" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// FailClosedDNSFallbackSuffixes returns, sorted and de-duplicated, every
// domain_suffix that dns.rules (and access-group split-DNS) bind to a server
// reached via the client — the names the armed fallback set must capture.
func FailClosedDNSFallbackSuffixes(cfg *config.Config, client string) []string {
	if cfg == nil {
		return nil
	}
	via := map[string]bool{}
	for _, s := range cfg.DNS.Servers {
		if dnsDetourClient(cfg, s.Detour) == client {
			via[s.Tag] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	add := func(suffix string) {
		suffix = strings.TrimSpace(suffix)
		if suffix == "" || seen[suffix] {
			return
		}
		seen[suffix] = true
		out = append(out, suffix)
	}
	for _, r := range cfg.DNS.Rules {
		if !via[r.Server] {
			continue
		}
		for _, suffix := range r.DomainSuffix {
			add(suffix)
		}
	}
	for _, name := range accessGroupNames(cfg) {
		group := cfg.AccessGroups[name]
		if len(group.DNS.Servers) == 0 || dnsDetourClient(cfg, group.Via) != client {
			continue
		}
		for _, suffix := range cleanAccessGroupDomains(group.Domains) {
			add(suffix)
		}
	}
	sort.Strings(out)
	return out
}

// dnsDetourClient extracts the client a detour reference names ("" for
// direct / block / an extra outbound / unknown). Accepts both the normalized
// `via:<client>` form and a bare client name.
func dnsDetourClient(cfg *config.Config, ref string) string {
	name := strings.TrimPrefix(strings.TrimSpace(ref), "via:")
	if name == "" || strings.Contains(name, ":") {
		return ""
	}
	if _, ok := cfg.Clients[name]; !ok {
		return ""
	}
	return name
}

// FailClosedDNSFallbackRuleSetArmed renders one client's armed body: the
// suffixes FailClosedDNSFallbackSuffixes found, as a single domain_suffix
// rule. No suffixes → the disarmed body (nothing to capture). Deterministic
// bytes (sorted input, fixed layout) so the guard's compare-before-write holds.
func FailClosedDNSFallbackRuleSetArmed(cfg *config.Config, client string) []byte {
	suffixes := FailClosedDNSFallbackSuffixes(cfg, client)
	if len(suffixes) == 0 {
		return FailClosedDNSFallbackRuleSetDisarmed
	}
	var b strings.Builder
	b.WriteString("{\n  \"version\": 1,\n  \"rules\": [\n    {\n      \"domain_suffix\": [")
	for i, s := range suffixes {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Quote(s))
	}
	b.WriteString("]\n    }\n  ]\n}\n")
	return []byte(b.String())
}

func failClosedDNSFallbackRuleSetEntry(cfg *config.Config, client string) map[string]any {
	return map[string]any{
		"type":   "local",
		"tag":    FailClosedDNSFallbackRuleSetTag(client),
		"format": "source",
		"path":   FailClosedDNSFallbackRuleSetPath(cfg, client),
	}
}

// FailClosedDNSFallbackTTL caps the TTL of every answer the fallback server
// gives for a down client's names. Those answers are mostly NXDOMAIN (a public
// resolver does not know an intranet name) carrying the public zone's SOA,
// i.e. up to an hour of negative caching downstream (Windows resolver,
// browsers) after the client is back. 30s keeps the outage's own query rate
// paced and the recovery tail short.
const FailClosedDNSFallbackTTL uint32 = 30

// prependFailClosedDNSFallbackRules puts one {rule_set, server} rule per
// fallback client at the HEAD of dns.rules: it must outrank the user rule that
// binds the same suffix to the server behind the dead client, and it matches
// nothing while disarmed, so the position costs nothing in normal operation.
//
// The rule also keeps its answers out of sing-box's DNS cache. That cache is
// keyed by the question alone and consulted BEFORE dns.rules, so a fallback
// NXDOMAIN outlived the disarm by the zone's SOA minimum: incident 2026-10-02,
// two intranet hosts behind a corp OpenVPN client were still "name does not
// exist" 17 and 35 min after the client came back up (negative TTL 3600s),
// while names nobody asked during the outage resolved fine.
func prependFailClosedDNSFallbackRules(cfg *config.Config, dnsBlock map[string]any) map[string]any {
	clients := FailClosedDNSFallbackClients(cfg)
	if len(clients) == 0 {
		return dnsBlock
	}
	if dnsBlock == nil {
		dnsBlock = map[string]any{}
	}
	head := make([]map[string]any, 0, len(clients))
	for _, client := range clients {
		head = append(head, map[string]any{
			"rule_set":      []any{FailClosedDNSFallbackRuleSetTag(client)},
			"server":        cfg.Clients[client].OnDown.DNS,
			"disable_cache": true,
			"rewrite_ttl":   FailClosedDNSFallbackTTL,
		})
	}
	rules, _ := dnsBlock["rules"].([]map[string]any)
	dnsBlock["rules"] = append(head, rules...)
	return dnsBlock
}

func failClosedRuleSetEntry(cfg *config.Config) map[string]any {
	return map[string]any{
		"type":   "local",
		"tag":    FailClosedRuleSetTag,
		"format": "source",
		"path":   FailClosedRuleSetPath(cfg),
	}
}

func failClosedDNSRuleSetEntry(cfg *config.Config) map[string]any {
	return map[string]any{
		"type":   "local",
		"tag":    FailClosedDNSRuleSetTag,
		"format": "source",
		"path":   FailClosedDNSRuleSetPath(cfg),
	}
}

func failClosedDropRule() map[string]any {
	return map[string]any{
		"rule_set": []any{FailClosedRuleSetTag},
		"action":   "reject",
	}
}

// failClosedDNSDropRule is the terminal dns rule fed by the armed DNS
// rule-set. method:drop (not the default REFUSED) is the point: a refused
// answer arrives instantly and the app retries instantly — the same unpaced
// loop fail-closed exists to prevent, relocated into the resolver.
func failClosedDNSDropRule() map[string]any {
	return map[string]any{
		"rule_set": []any{FailClosedDNSRuleSetTag},
		"action":   "reject",
		"method":   "drop",
	}
}

// appendFailClosedDNSDropRule anchors the DNS drop rule after every other
// dns rule, mirroring the route-layer terminal placement: specific resolvers
// (corp domains over their own clients, bootstrap-direct) must win while
// armed, only the residue that would ride the default egress gets dropped.
func appendFailClosedDNSDropRule(dnsBlock map[string]any) map[string]any {
	if dnsBlock == nil {
		dnsBlock = map[string]any{}
	}
	rules, _ := dnsBlock["rules"].([]map[string]any)
	dnsBlock["rules"] = append(rules, failClosedDNSDropRule())
	return dnsBlock
}

// Dynamic destination-bypass rule-sets. Any process_name rule in the config
// forces sing-box to run a process lookup for EVERY new connection before the
// first rule is evaluated (v1.11.15 route/route.go:288: FindProcessInfo fires
// whenever the searcher exists, and the searcher is built once at Start when
// any rule needs it). On Windows each lookup fetches the full TCP/UDP owner
// table and scans it linearly, so the per-flow price grows with socket-table
// size — worst exactly during flow-churn storms (measured 53-130% of a core;
// diagnosis 2026-08-31). The generator therefore emits ZERO process rules and
// replaces them with two destination-based rules fed by local rule-set files
// the supervisor maintains at runtime (fswatch — no restart):
//
//   - DNSResolverRuleSetTag: the adapter-configured DNS resolver IPs. Replaces
//     the process-based DNS storm guard (svchost/dnscache:53 → direct): any
//     port-53 flow addressed to a real adapter resolver goes direct, queries
//     to anything else still fall through to the TUN hijack rule. The
//     supervisor refreshes the list from live adapter state, so DHCP changes
//     and VPN-pushed resolvers (Cisco) are picked up within a tick.
//   - ClientEndpointRuleSetTag: remote endpoints observed on sockets owned by
//     the active profile's VPN-client processes (the same executable catalog
//     the old process_name bypass carried). Process attribution moves from
//     sing-box's per-flow hot path into a low-frequency supervisor scan.
//
// Both files persist across restarts (render only creates missing ones), so
// learned endpoints survive and the first post-boot dial of a VPN client is
// already covered.
const (
	DNSResolverRuleSetTag      = "pilot-dns-resolvers"
	DNSResolverRuleSetFileName = "pilot-dns-resolvers.rules.json"

	ClientEndpointRuleSetTag      = "pilot-client-endpoints"
	ClientEndpointRuleSetFileName = "pilot-client-endpoints.rules.json"
)

// DynamicBypassRuleSetEmpty is the initial (and idle) body of both dynamic
// bypass rule-sets: match nothing. Byte-exact shared constant for the same
// reason as the fail-closed bodies — writers compare before writing to avoid
// fswatch churn.
var DynamicBypassRuleSetEmpty = []byte("{\n  \"version\": 1,\n  \"rules\": []\n}\n")

// DNSResolverRuleSetPath / ClientEndpointRuleSetPath mirror
// FailClosedRuleSetPath: same directory, same writer/reader contract.
func DNSResolverRuleSetPath(cfg *config.Config) string {
	return filepath.ToSlash(filepath.Join(filepath.Dir(cfg.SingBox.EffectivePath), DNSResolverRuleSetFileName))
}

func ClientEndpointRuleSetPath(cfg *config.Config) string {
	return filepath.ToSlash(filepath.Join(filepath.Dir(cfg.SingBox.EffectivePath), ClientEndpointRuleSetFileName))
}

func dnsResolverRuleSetEntry(cfg *config.Config) map[string]any {
	return map[string]any{
		"type":   "local",
		"tag":    DNSResolverRuleSetTag,
		"format": "source",
		"path":   DNSResolverRuleSetPath(cfg),
	}
}

func clientEndpointRuleSetEntry(cfg *config.Config) map[string]any {
	return map[string]any{
		"type":   "local",
		"tag":    ClientEndpointRuleSetTag,
		"format": "source",
		"path":   ClientEndpointRuleSetPath(cfg),
	}
}

// DefaultEgressClient names the client backing route.final for the given
// profile, or "" when the default egress is not a client (direct / block).
// The fail-closed guard uses it to decide when the terminal drop rule-set
// must be armed: only the default egress client's outage turns the whole
// TUN's residue traffic into a reject storm; named-rule clients keep the
// selector-only behaviour.
func DefaultEgressClient(cfg *config.Config, profile string) string {
	tag, err := DesiredEgress(cfg, profile)
	if err != nil {
		return ""
	}
	tag = strings.TrimPrefix(tag, FailClosedSelectorPrefix)
	if _, ok := cfg.Clients[tag]; !ok {
		return ""
	}
	return tag
}

// IsPilotSelectorTag reports whether tag is one of the supervisor-owned
// selector outbounds rather than a client outbound. Connection attribution
// (clash_api chains) uses it to look past the wrapper at the real underlay.
func IsPilotSelectorTag(tag string) bool {
	return tag == EgressSelectorTag || strings.HasPrefix(tag, FailClosedSelectorPrefix)
}

// guardedTag maps a resolved client tag onto the tag routes must reference:
// the client itself in `pass` mode, its fail-closed selector in `block` mode.
// Non-client tags (direct / block / extra outbounds) pass through untouched.
func guardedTag(cfg *config.Config, tag string) string {
	if !cfg.FailClosedOnClientDown() {
		return tag
	}
	if _, isClient := cfg.Clients[tag]; !isClient {
		return tag
	}
	return FailClosedSelectorTag(tag)
}

// buildFailClosedSelectors emits one selector per emitted client. `default`
// is the client, so a fresh sing-box starts transparent and the supervisor's
// guard asserts the real state within a tick; interrupt_exist_connections
// makes a flip take effect on live flows instead of only on new ones. A
// client with on_down.outbound gets that resolved fallback as a third member
// — the guard flips to it instead of block (FailClosedDownMember).
func buildFailClosedSelectors(cfg *config.Config, emit []string) ([]map[string]any, error) {
	if !cfg.FailClosedOnClientDown() {
		return nil, nil
	}
	out := make([]map[string]any, 0, len(emit))
	for _, name := range emit {
		tag := FailClosedSelectorTag(name)
		if _, taken := cfg.Clients[tag]; taken {
			return nil, fmt.Errorf("client name %q collides with the fail-closed selector tag for client %q; rename the client or set routing.on_client_down: pass", tag, name)
		}
		members := []string{name, tagBlock}
		if ref := cfg.Clients[name].OnDown.Outbound; ref != "" {
			fallback, err := mapOutboundRef(cfg, ref)
			if err != nil {
				return nil, fmt.Errorf("clients.%s.on_down.outbound: %w", name, err)
			}
			if fallback == tagDirect || fallback == tag {
				return nil, fmt.Errorf("clients.%s.on_down.outbound %q is not a fallback exit (direct / the client itself)", name, ref)
			}
			if fallback != tagBlock {
				members = append(members, fallback)
			}
		}
		out = append(out, map[string]any{
			"type":                        "selector",
			"tag":                         tag,
			"outbounds":                   toAnySlice(members),
			"default":                     name,
			"interrupt_exist_connections": true,
		})
	}
	return out, nil
}

// Build assembles the in-memory sing-box config map for the active profile.
// Use applyOverrides to layer the YAML escape hatch on top, then Render to
// serialize.
//
// The returned map uses map[string]any throughout so applyOverrides can
// merge raw YAML maps and so JSON Patch (RFC 6902) operates on a uniform
// shape.
func Build(cfg *config.Config, profile string, vpnProfiles []vpnconfig.Profile) (map[string]any, error) {
	if cfg == nil {
		return nil, fmt.Errorf("nil config")
	}
	if cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		return nil, fmt.Errorf("sbgen.Build called in config_mode %q (want auto)", cfg.SingBox.ConfigMode)
	}
	if cfg.SingBox.TUNInterface == "" {
		return nil, fmt.Errorf("singbox.tun_interface is empty")
	}
	members, err := profileMembers(cfg, profile)
	if err != nil {
		return nil, err
	}
	// Hot profile switching: emit the union of all profiles so every profile
	// renders byte-identical JSON — the active profile's egress is runtime
	// selector state, not artifact content. Restart mode keeps per-profile
	// emission.
	emit := members
	if cfg.HotProfileSwitch() {
		emit = cfg.ProfileUnion()
	}

	// Per-client outbounds.
	outbounds := make([]map[string]any, 0, len(emit)+4)
	for _, name := range emit {
		spec, ok := cfg.Clients[name]
		if !ok {
			return nil, fmt.Errorf("profile %q references unknown client %q", profile, name)
		}
		ob, err := outboundFor(name, spec)
		if err != nil {
			return nil, fmt.Errorf("client %q: %w", name, err)
		}
		outbounds = append(outbounds, ob)
	}
	outbounds = append(outbounds,
		map[string]any{"type": "dns", "tag": tagDNS},
		map[string]any{"type": "direct", "tag": tagDirect},
		map[string]any{"type": "block", "tag": tagBlock},
	)

	// Fail-closed routing (routing.on_client_down: block): every client gets a
	// selector over [<client>, block] and every reference to the client points
	// at that selector instead. Emitted after the block outbound it selects.
	failClosed, err := buildFailClosedSelectors(cfg, emit)
	if err != nil {
		return nil, err
	}
	outbounds = append(outbounds, failClosed...)

	// default outbound for route.final: access_groups default, explicit
	// routing.default, else fallback first-tunnel → first-proxy → direct.
	finalTag, err := resolveDefaultOutbound(cfg, profile, members)
	if err != nil {
		return nil, err
	}
	if cfg.HotProfileSwitch() && len(emit) > 0 {
		selector, err := buildEgressSelector(cfg, emit)
		if err != nil {
			return nil, err
		}
		outbounds = append(outbounds, selector)
		finalTag = EgressSelectorTag
	}

	strictRoute := defaultTUNStrictRoute
	if cfg.SingBox.TUNStrictRoute != nil {
		strictRoute = *cfg.SingBox.TUNStrictRoute
	}
	tunStack := EffectiveTUNStack(cfg)

	tunInbound := map[string]any{
		"type":           "tun",
		"tag":            "tun-in",
		"interface_name": cfg.SingBox.TUNInterface,
		"mtu":            defaultTUNMTU,
		"address":        toAnySlice(defaultTUNAddress),
		"auto_route":     defaultTUNAutoRoute,
		"strict_route":   strictRoute,
		"stack":          tunStack,
	}
	routeAddress := defaultTUNRouteAddress
	if cfg.SingBox.TUNRouteAddress != nil {
		routeAddress = cfg.SingBox.TUNRouteAddress
	}
	if len(routeAddress) > 0 {
		tunInbound["route_address"] = toAnySlice(routeAddress)
	}
	// route_exclude_address — CIDR'ы, которые TUN-инжектор НЕ перехватывает,
	// т.е. auto_route НЕ строит для них TUN-маршрут → ОС гонит их по
	// физическому шлюзу мимо sing-box. Два источника, слитых сюда:
	//  - tun_route_exclude_address: VPN-bootstrap endpoint'ы (Cisco/OpenVPN
	//    сервер) — иначе пакет к серверу попадает в наш TUN → loopback-reject;
	//  - admin_bypass_hosts: SSH к собственным VPS — туннель им не нужен, а его
	//    флап рвёт админ-сессии (нормализованы в host-CIDR).
	if excl := mergeExcludeAddresses(cfg); len(excl) > 0 {
		tunInbound["route_exclude_address"] = toAnySlice(excl)
	}

	// route.rules starts with generated protection rules, then each YAML
	// routing.rules[] entry becomes a sing-box rule with match-fields +
	// outbound tag.
	routeRules, err := buildRouteRules(cfg, profile, vpnProfiles)
	if err != nil {
		return nil, err
	}
	routeRules = prependDoHBlockRules(routeRules, cfg)
	routeRules = prependTUNDNSRule(routeRules)
	routeRules = prependDNSResolverBypassRule(routeRules)
	routeRules = prependTUNPeerDNSRule(routeRules)
	if cfg.FailClosedOnClientDown() {
		routeRules = append(routeRules, failClosedDropRule())
	}
	route := map[string]any{
		"final": finalTag,
		// auto_detect_interface — критично на Windows с TUN-режимом:
		// без него `direct` outbound отправляет пакет в системный стек,
		// тот видит дефолт через singbox-master-tun, пакет возвращается
		// в sing-box → i/o timeout петля. С auto_detect_interface=true
		// sing-box при старте находит реальную физическую карту с
		// дефолтным маршрутом и биндит direct исходящие на неё в обход
		// собственного TUN. См. https://sing-box.sagernet.org/configuration/route/
		"auto_detect_interface": true,
	}
	if len(routeRules) > 0 {
		route["rules"] = routeRules
	}
	ruleSets := []map[string]any{dnsResolverRuleSetEntry(cfg)}
	if clientEndpointBypassEnabled(cfg, profile) {
		ruleSets = append(ruleSets, clientEndpointRuleSetEntry(cfg))
	}
	if cfg.FailClosedOnClientDown() {
		for _, client := range FailClosedDNSFallbackClients(cfg) {
			ruleSets = append(ruleSets, failClosedDNSFallbackRuleSetEntry(cfg, client))
		}
		ruleSets = append(ruleSets, failClosedRuleSetEntry(cfg), failClosedDNSRuleSetEntry(cfg))
	}
	route["rule_set"] = ruleSets

	// dns: servers + rules. Generator emits the dns block only when the user
	// configured something (sing-box defaults are sane otherwise).
	dnsBlock, err := buildDNS(cfg, profile, vpnProfiles)
	if err != nil {
		return nil, err
	}
	if dnsBlock == nil {
		dnsBlock = defaultDNSBlock()
	}
	if cfg.FailClosedOnClientDown() {
		dnsBlock = prependFailClosedDNSFallbackRules(cfg, dnsBlock)
		dnsBlock = appendFailClosedDNSDropRule(dnsBlock)
	}

	logLevel := cfg.SingBox.LogLevel
	if logLevel == "" {
		logLevel = config.SingBoxLogInfo
	}
	out := map[string]any{
		"log": map[string]any{"level": logLevel},
		"inbounds": []map[string]any{
			tunInbound,
		},
		"outbounds": outbounds,
		"route":     route,
	}
	out["dns"] = dnsBlock
	if exp := buildExperimental(cfg); exp != nil {
		out["experimental"] = exp
	}

	return out, nil
}

// buildExperimental emits sing-box's experimental block — currently only the
// read-only clash_api controller, which the watchdog UI uses to fetch live
// connections, byte counts, and which routing rule matched per connection.
//
// Returns nil when clash_api is explicitly disabled (cfg.ClashAPI.Enabled set
// to false) or when no host:port can be derived from the URL. The default
// post-applyDefaults state is enabled with bind 127.0.0.1:9090.
func buildExperimental(cfg *config.Config) map[string]any {
	if !cfg.ClashAPI.IsEnabled() {
		return nil
	}
	hostport := cfg.ClashAPI.HostPort()
	if hostport == "" {
		return nil
	}
	clash := map[string]any{
		"external_controller": hostport,
	}
	if secret := strings.TrimSpace(cfg.ClashAPI.Secret); secret != "" {
		clash["secret"] = secret
	}
	return map[string]any{
		"clash_api": clash,
	}
}

// profileMembers resolves the active profile into an ordered client list.
// Fresh auto-config installs intentionally have no clients/profiles yet; that
// bootstrap shape is valid and generates a direct-only sing-box config.
func profileMembers(cfg *config.Config, profile string) ([]string, error) {
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	if profile == "" {
		if len(cfg.Clients) == 0 && len(cfg.Profiles) == 0 {
			return nil, nil
		}
		return nil, fmt.Errorf("default_profile is empty")
	}
	members, ok := cfg.Profiles[profile]
	if !ok {
		return nil, fmt.Errorf("profile %q is not declared", profile)
	}
	return members, nil
}

// emissionMembers resolves the client set the generator emits for the active
// profile: per-profile members in restart mode, the all-profiles union in hot
// profile-switch mode (byte-identical renders). The requested profile is
// still validated so unknown-profile errors surface identically in both modes.
func emissionMembers(cfg *config.Config, profile string) ([]string, error) {
	members, err := profileMembers(cfg, profile)
	if err != nil {
		return nil, err
	}
	if cfg.HotProfileSwitch() {
		return cfg.ProfileUnion(), nil
	}
	return members, nil
}

// DesiredEgress resolves the egress outbound tag profile `profile` wants as
// route.final: access-group default → routing.default → first tunnel member →
// first proxy member → direct. In hot profile-switch mode this is the value
// the supervisor asserts on the pilot-egress selector after profile switches
// and sing-box starts; in restart mode Build wires it into route.final
// directly.
func DesiredEgress(cfg *config.Config, profile string) (string, error) {
	members, err := profileMembers(cfg, profile)
	if err != nil {
		return "", err
	}
	return resolveDefaultOutbound(cfg, profile, members)
}

// buildEgressSelector emits the hot-switch selector outbound. Its JSON
// `default` is profile-invariant (the default profile's resolved egress);
// the supervisor asserts the ACTIVE profile's egress at runtime through the
// clash_api. interrupt_exist_connections makes a switch visible immediately —
// without it long-lived flows keep exiting through the previous egress.
func buildEgressSelector(cfg *config.Config, emit []string) (map[string]any, error) {
	if _, taken := cfg.Clients[EgressSelectorTag]; taken {
		return nil, fmt.Errorf("client name %q collides with the hot profile-switch selector tag; rename the client", EgressSelectorTag)
	}
	def, err := DesiredEgress(cfg, cfg.DefaultProfile)
	if err != nil {
		return nil, fmt.Errorf("hot profile switch: resolve default egress: %w", err)
	}
	candidates := make([]string, 0, len(emit)+2)
	seen := make(map[string]bool, len(emit)+2)
	add := func(tag string) {
		if tag == "" || seen[tag] {
			return
		}
		seen[tag] = true
		candidates = append(candidates, tag)
	}
	for _, name := range emit {
		// Fail-closed mode: the selector picks between per-client guards, not
		// raw clients, so a profile switch cannot route around the guard.
		add(guardedTag(cfg, name))
	}
	add(tagDirect)
	add(def) // routing.default may name a tag outside the union (e.g. block)
	return map[string]any{
		"type":                        "selector",
		"tag":                         EgressSelectorTag,
		"outbounds":                   toAnySlice(candidates),
		"default":                     def,
		"interrupt_exist_connections": true,
	}, nil
}

func buildRouteRules(cfg *config.Config, profile string, vpnProfiles []vpnconfig.Profile) ([]map[string]any, error) {
	out := make([]map[string]any, 0, len(cfg.Routing.Rules)+len(cfg.AccessGroups)+len(vpnProfiles))
	if cfg.Routing.AutoBootstrap {
		out = append(out, buildBootstrapRouteRules(cfg, profile, vpnProfiles)...)
	}
	agRules, err := buildAccessGroupRouteRules(cfg)
	if err != nil {
		return nil, err
	}
	out = append(out, agRules...)
	for i, r := range cfg.Routing.Rules {
		tag, err := mapOutboundRef(cfg, r.Outbound)
		if err != nil {
			return nil, fmt.Errorf("routing.rules[%d].outbound: %w", i, err)
		}
		rule := map[string]any{
			"outbound": tag,
		}
		if len(r.Match.DomainSuffix) > 0 {
			rule["domain_suffix"] = toAnySlice(r.Match.DomainSuffix)
		}
		if len(r.Match.IPCidr) > 0 {
			rule["ip_cidr"] = toAnySlice(r.Match.IPCidr)
		}
		if len(r.Match.GeoIP) > 0 {
			rule["geoip"] = toAnySlice(r.Match.GeoIP)
		}
		if len(r.Match.ProcessName) > 0 {
			rule["process_name"] = toAnySlice(r.Match.ProcessName)
		}
		if len(r.Match.RuleSet) > 0 {
			rule["rule_set"] = toAnySlice(r.Match.RuleSet)
		}
		// B55a — network / port / port_range pass-through. Sing-box has
		// supported these matchers natively since 1.0; sbgen just forwards.
		// Validation lives in config.validateRouteMatch (config.go).
		if len(r.Match.Network) > 0 {
			rule["network"] = toAnySlice(r.Match.Network)
		}
		if len(r.Match.Port) > 0 {
			ports := make([]any, len(r.Match.Port))
			for i, p := range r.Match.Port {
				ports[i] = p
			}
			rule["port"] = ports
		}
		if len(r.Match.PortRange) > 0 {
			rule["port_range"] = toAnySlice(r.Match.PortRange)
		}
		out = append(out, rule)
	}
	// Cross-VPN trampoline safety net: VPN client processes' bookkeeping
	// traffic (broker conn, peer keepalives) must bypass sing-box, otherwise
	// it loops back through the very tunnel they are trying to maintain.
	// Emitted AT THE END so destination-specific user rules (e.g.
	// `domain_suffix: corp-y.example → via:openvpn`) win — that is the
	// trampoline property: karing.exe → corp-y.example still routes via OpenVPN
	// because the domain rule matches first; karing.exe → its-own-broker
	// falls through to this rule and goes direct. Since the find_process
	// removal the rule matches by learned destination (rule-set) instead of
	// by process, so "its-own-broker" means "an endpoint the supervisor has
	// seen a client process dial".
	if rule := buildClientEndpointBypassRule(cfg, profile); rule != nil {
		out = append(out, rule)
	}
	return out, nil
}

// clientEndpointBypassEnabled reports whether the destination-based client
// bypass surface is active: the user has not opted out
// (routing.auto_process_bypass: false) and the profile has at least one
// client whose `kind` maps to a known executable list — otherwise the
// supervisor's endpoint scanner would have no processes to attribute and the
// rule-set could never match anything.
func clientEndpointBypassEnabled(cfg *config.Config, profile string) bool {
	if cfg == nil || !cfg.Routing.IsAutoProcessBypassEnabled() {
		return false
	}
	members, err := emissionMembers(cfg, profile)
	if err != nil {
		return false
	}
	for _, name := range members {
		if spec, ok := cfg.Clients[name]; ok && len(clientmeta.ProcessNamesForBypass(spec)) > 0 {
			return true
		}
	}
	return false
}

// buildClientEndpointBypassRule is the successor of the old auto
// `process_name → direct` rule (removed with the rest of the process rules —
// see the DNSResolverRuleSetTag comment for why even one process rule makes
// every flow pay a full socket-table scan). Same position, same trampoline
// contract, destination-based:
//
//	{ "outbound": "direct", "rule_set": ["pilot-client-endpoints"] }
func buildClientEndpointBypassRule(cfg *config.Config, profile string) map[string]any {
	if !clientEndpointBypassEnabled(cfg, profile) {
		return nil
	}
	return map[string]any{
		"outbound": tagDirect,
		"rule_set": []any{ClientEndpointRuleSetTag},
	}
}

// AutoBypassProcessNames returns the executable names whose sockets the
// supervisor attributes when maintaining the client-endpoint bypass rule-set
// (empty when the bypass is opted out or no client has a known kind). Single
// source for the endpoint scanner and the UI bypass-surface panel, so the
// panel and the learned rule-set can never disagree about which clients are
// covered.
func AutoBypassProcessNames(cfg *config.Config, profile string) []string {
	if cfg == nil || !cfg.Routing.IsAutoProcessBypassEnabled() {
		return nil
	}
	members, err := emissionMembers(cfg, profile)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	procs := make([]string, 0, len(members)*4)
	for _, name := range members {
		spec, ok := cfg.Clients[name]
		if !ok {
			continue
		}
		// Proxy clients are excluded on purpose (2026-09-15). The learned
		// bypass rests on an assumption that only holds for a tunnel client:
		// its process dials its own server and nothing else, because the rest
		// of its traffic travels inside the tunnel, so every remote address
		// seen on its sockets really is a bootstrap endpoint. A proxy client is
		// the opposite — it IS the pilot's upstream, so every site the machine
		// visits appears on its sockets. Learning from it turns ordinary
		// destinations into direct-egress rules: measured here within an hour
		// of a clean list, Cloudflare, Google and the MAX messenger ranges had
		// all been absorbed and were leaving the machine without the VPN.
		//
		// A proxy underlay that genuinely needs its nodes exempted declares
		// them in admin_bypass_hosts, which is explicit, bounded and reviewable
		// — unlike a list that grows from whatever the user happened to open.
		if spec.Type == config.TypeProxy {
			continue
		}
		for _, p := range clientmeta.ProcessNamesForBypass(spec) {
			key := strings.ToLower(strings.TrimSpace(p))
			if key == "" || seen[key] {
				continue
			}
			seen[key] = true
			procs = append(procs, p)
		}
	}
	if len(procs) == 0 {
		return nil
	}
	sort.Strings(procs)
	return procs
}

func buildBootstrapRouteRules(cfg *config.Config, profile string, vpnProfiles []vpnconfig.Profile) []map[string]any {
	endpoints := bootstrapdiag.Analyze(cfg, profile, vpnProfiles)
	if len(endpoints) == 0 {
		return nil
	}
	out := make([]map[string]any, 0, len(endpoints))
	seen := map[string]bool{}
	for _, ep := range endpoints {
		host := cleanBootstrapHost(ep.Host)
		if host == "" || bootstrapdiag.Covered(cfg, host) {
			continue
		}
		if ip := net.ParseIP(host); ip != nil {
			cidr := bootstrapdiag.BootstrapCIDR(ip)
			key := "ip:" + cidr
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, map[string]any{
				"ip_cidr":  []any{cidr},
				"outbound": tagDirect,
			})
			continue
		}
		domain := cleanBootstrapDomain(host)
		if domain == "" {
			continue
		}
		key := "domain:" + strings.ToLower(domain)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, map[string]any{
			"domain_suffix": []any{domain},
			"outbound":      tagDirect,
		})
	}
	return out
}

func buildAccessGroupRouteRules(cfg *config.Config) ([]map[string]any, error) {
	if len(cfg.AccessGroups) == 0 {
		return nil, nil
	}
	names := accessGroupNames(cfg)
	out := make([]map[string]any, 0, len(names)*2)
	for _, name := range names {
		group := cfg.AccessGroups[name]
		tag, err := mapAccessGroupVia(cfg, group.Via)
		if err != nil {
			return nil, fmt.Errorf("access_groups.%s.via: %w", name, err)
		}
		if len(group.Domains) > 0 {
			out = append(out, map[string]any{
				"domain_suffix": toAnySlice(cleanAccessGroupDomains(group.Domains)),
				"outbound":      tag,
			})
		}
		if len(group.IPCidrs) > 0 {
			out = append(out, map[string]any{
				"ip_cidr":  toAnySlice(cleanStrings(group.IPCidrs)),
				"outbound": tag,
			})
		}
	}
	return out, nil
}

func prependTUNDNSRule(rules []map[string]any) []map[string]any {
	dnsRule := map[string]any{
		"inbound":  "tun-in",
		"network":  []any{"tcp", "udp"},
		"port":     53,
		"outbound": tagDNS,
	}
	out := make([]map[string]any, 0, len(rules)+1)
	out = append(out, dnsRule)
	out = append(out, rules...)
	return out
}

func prependDNSResolverBypassRule(rules []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(rules)+1)
	out = append(out, dnsResolverBypassRule())
	out = append(out, rules...)
	return out
}

// dnsResolverBypassRule is the destination-based successor of the old
// process-based DNS storm guard (svchost/dnscache:53 → direct). Port-53
// traffic to a live adapter resolver goes direct so the Windows resolver's
// real upstream queries escape the TUN hijack; everything else on port 53
// still falls through to the hijack rule below it. The rule-set body is
// runtime state maintained by the supervisor from adapter DNS configuration.
func dnsResolverBypassRule() map[string]any {
	return map[string]any{
		"rule_set": []any{DNSResolverRuleSetTag},
		"port":     53,
		"outbound": tagDirect,
	}
}

// tunDNSSubnet is the TUN's own /30 in network form ("172.19.0.0/30") —
// derived from defaultTUNAddress so the two can never drift apart.
func tunDNSSubnet() string {
	_, ipnet, err := net.ParseCIDR(defaultTUNAddress[0])
	if err != nil {
		// defaultTUNAddress is a package literal; a parse failure is a
		// programming error, not a runtime condition.
		panic(fmt.Sprintf("sbgen: defaultTUNAddress %q is not a CIDR: %v", defaultTUNAddress[0], err))
	}
	return ipnet.String()
}

// prependTUNPeerDNSRule closes the B20 gap: sing-box registers the TUN peer
// (172.19.0.2) as the adapter's DNS server, so the Windows resolver
// (svchost/dnscache) queries it constantly — but the storm guard routed ALL
// svchost port-53 traffic to `direct`, which sends packets addressed to the
// TUN's own subnet out the physical NIC into a black hole. Measured live
// (2026-08-30): 15 standing UDP flows svchost→172.19.0.2:53 with zero reply
// bytes, the resolver retrying a dead server forever, one fresh conn-track
// entry + process lookup per retry, and every system resolution waiting out
// the silent server's timeout. This rule sits IN FRONT of the storm guard and
// hijacks only queries addressed to the TUN's own /30 into dns-out, so the
// resolver finally gets answers; svchost queries to any real upstream still
// hit the guard and bypass via direct, which is the storm the guard exists
// to prevent.
func prependTUNPeerDNSRule(rules []map[string]any) []map[string]any {
	out := make([]map[string]any, 0, len(rules)+1)
	out = append(out, tunPeerDNSRule())
	out = append(out, rules...)
	return out
}

func tunPeerDNSRule() map[string]any {
	return map[string]any{
		"ip_cidr":  []any{tunDNSSubnet()},
		"port":     53,
		"outbound": tagDNS,
	}
}

// Well-known public DoH/DoT endpoints rejected when
// dns.force_system_resolver is set (B50.2). domain_suffix also covers vendor
// subdomains (mozilla.cloudflare-dns.com, chrome.cloudflare-dns.com); the IP
// literals close the bootstrap path browsers use when the DoH hostname
// itself cannot resolve. Ports: 443 (DoH/DoH3) + 853 (DoT). Deliberately
// curated and small — these hosts serve nothing but resolver endpoints, so
// rejecting them breaks no ordinary browsing.
var (
	dohBlockDomainSuffixes = []string{
		"dns.google",
		"cloudflare-dns.com",
		"one.one.one.one",
		"dns.quad9.net",
		"doh.opendns.com",
	}
	dohBlockIPCIDRs = []string{
		"1.1.1.1/32", "1.0.0.1/32",
		"8.8.8.8/32", "8.8.4.4/32",
		"9.9.9.9/32", "149.112.112.112/32",
	}
	dohBlockPorts = []any{443, 853}
)

// prependDoHBlockRules emits the B50.2 reject pair ahead of user rules so no
// via:-rule can route DoH traffic out first. Build-order note: this runs
// BEFORE prependTUNDNSRule/prependDNSResolverBypassRule, so the final order is
// [resolver-bypass, tun-dns, doh-domains, doh-ips, user rules…] — positions
// 2-3 keep the rules clear of ensureDNSStormGuard's index-0 drop (B20).
func prependDoHBlockRules(rules []map[string]any, cfg *config.Config) []map[string]any {
	if cfg == nil || !cfg.DNS.ForceSystemResolver {
		return rules
	}
	out := make([]map[string]any, 0, len(rules)+2)
	out = append(out,
		map[string]any{
			"domain_suffix": toAnySlice(dohBlockDomainSuffixes),
			"port":          dohBlockPorts,
			"outbound":      tagBlock,
		},
		map[string]any{
			"ip_cidr":  toAnySlice(dohBlockIPCIDRs),
			"port":     dohBlockPorts,
			"outbound": tagBlock,
		})
	out = append(out, rules...)
	return out
}

func buildDNS(cfg *config.Config, profile string, vpnProfiles []vpnconfig.Profile) (map[string]any, error) {
	bootstrapDomains := buildBootstrapDomains(cfg, profile, vpnProfiles)
	if cfg.DNS.IsZero() && len(cfg.AccessGroups) == 0 && len(bootstrapDomains) == 0 {
		return nil, nil
	}
	servers := make([]map[string]any, 0, len(cfg.DNS.Servers)+len(cfg.AccessGroups)+1)
	rules := []map[string]any{}
	for _, name := range accessGroupNames(cfg) {
		group := cfg.AccessGroups[name]
		if len(group.DNS.Servers) == 0 {
			continue
		}
		tag, err := mapAccessGroupVia(cfg, group.Via)
		if err != nil {
			return nil, fmt.Errorf("access_groups.%s.via: %w", name, err)
		}
		serverTag := "ag-" + name
		for i, addr := range cleanStrings(group.DNS.Servers) {
			entryTag := serverTag
			if i > 0 {
				entryTag = fmt.Sprintf("%s-%d", serverTag, i+1)
			}
			entry, err := dnsServerFor(entryTag, addr, tag)
			if err != nil {
				return nil, fmt.Errorf("access_groups.%s.dns.servers[%d]: %w", name, i, err)
			}
			servers = append(servers, entry)
			if i == 0 && len(group.Domains) > 0 {
				rules = append(rules, map[string]any{
					"domain_suffix": toAnySlice(cleanAccessGroupDomains(group.Domains)),
					"server":        entryTag,
				})
			}
		}
	}
	for i, s := range cfg.DNS.Servers {
		detour := ""
		if s.Detour != "" {
			tag, err := mapOutboundRef(cfg, s.Detour)
			if err != nil {
				return nil, fmt.Errorf("dns.servers[%d].via: %w", i, err)
			}
			detour = tag
		}
		entry, err := dnsServerFor(s.Tag, s.Address, detour)
		if err != nil {
			return nil, fmt.Errorf("dns.servers[%d].address: %w", i, err)
		}
		servers = append(servers, entry)
	}
	for _, r := range cfg.DNS.Rules {
		rule := map[string]any{
			"server": r.Server,
		}
		if len(r.DomainSuffix) > 0 {
			rule["domain_suffix"] = toAnySlice(r.DomainSuffix)
		}
		rules = append(rules, rule)
	}
	if len(bootstrapDomains) > 0 {
		if len(servers) == 0 {
			servers = append(servers, defaultLocalDNSServer())
		}
		serverTag := uniqueDNSServerTag(servers, "bootstrap-direct")
		entry, err := dnsServerFor(serverTag, "1.1.1.1", tagDirect)
		if err != nil {
			return nil, fmt.Errorf("bootstrap dns server: %w", err)
		}
		servers = append(servers, entry)
		bootstrapRule := map[string]any{
			"domain_suffix": toAnySlice(bootstrapDomains),
			"server":        serverTag,
		}
		rules = append([]map[string]any{bootstrapRule}, rules...)
	}
	out := map[string]any{}
	if len(servers) > 0 {
		out["servers"] = servers
	}
	if len(bootstrapDomains) > 0 && len(cfg.DNS.Servers) == 0 && len(cfg.AccessGroups) == 0 {
		out["final"] = "local"
	}
	if len(rules) > 0 {
		out["rules"] = rules
	}
	return out, nil
}

func buildBootstrapDomains(cfg *config.Config, profile string, vpnProfiles []vpnconfig.Profile) []string {
	if cfg == nil || !cfg.Routing.AutoBootstrap {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, ep := range bootstrapdiag.Analyze(cfg, profile, vpnProfiles) {
		host := cleanBootstrapHost(ep.Host)
		if host == "" || bootstrapdiag.Covered(cfg, host) || net.ParseIP(host) != nil {
			continue
		}
		domain := cleanBootstrapDomain(host)
		if domain == "" {
			continue
		}
		key := strings.ToLower(domain)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, domain)
	}
	return out
}

// defaultDNSBlock is the DNS section emitted when the config asks for nothing
// specific (no dns:, no access groups, no bootstrap domains) — the minimal /
// first-run shape.
//
// It MUST stay in the 1.11 legacy form: `address: "local"` (resolve through the
// system resolver), not the 1.12 typed form `type: "local"`. The pinned
// sing-box 1.11.15 rejects the typed key outright — `dns.servers[0].type: json:
// unknown field "type"` — so a minimal config did not merely lose DNS policy,
// it refused to start at all (B102). The typed form arrives with B8 (1.13
// rewrite), together with the rest of the schema.
func defaultDNSBlock() map[string]any {
	return map[string]any{
		"servers": []map[string]any{defaultLocalDNSServer()},
		"final":   "local",
	}
}

// defaultLocalDNSServer is the system-resolver DNS entry, in the one shape the
// pinned sing-box accepts. Both emitters (the default block and the bootstrap
// branch of buildDNS, which needs a server to make "final" resolvable) go
// through here so the legacy form cannot drift back to the typed one in just
// one of them — which is exactly how B102 survived: the default block was
// noticed, the bootstrap copy was not.
func defaultLocalDNSServer() map[string]any {
	return map[string]any{
		"tag":     "local",
		"address": "local",
	}
}

// dnsServerFor builds a sing-box 1.11.x legacy DNS server entry.
// In 1.11 the address itself encodes the scheme; bare host means UDP.
// We deliberately stay on 1.11.x because 1.12+ removed functionality
// that this project relies on.
func dnsServerFor(tag, address, detour string) (map[string]any, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return nil, fmt.Errorf("empty DNS server address")
	}
	entry := map[string]any{}
	if tag != "" {
		entry["tag"] = tag
	}
	if detour != "" {
		entry["detour"] = detour
	}

	// In sing-box 1.11.x DNS servers use a single `address` field where
	// the scheme prefix (https://, tls://, quic://, dhcp://, etc.) selects
	// the server type. Bare host[:port] is UDP. Special tokens `local`
	// and `fakeip` are passed through unchanged.
	entry["address"] = address
	return entry, nil
}

func uniqueDNSServerTag(servers []map[string]any, base string) string {
	used := map[string]bool{}
	for _, s := range servers {
		raw, ok := s["tag"]
		if !ok || raw == nil {
			continue
		}
		if tag := strings.TrimSpace(fmt.Sprint(raw)); tag != "" {
			used[tag] = true
		}
	}
	if !used[base] {
		return base
	}
	for i := 2; ; i++ {
		tag := fmt.Sprintf("%s-%d", base, i)
		if !used[tag] {
			return tag
		}
	}
}

// outboundFor turns one ClientSpec into a sing-box outbound map. Only `type`
// is read — `kind` is purely diagnostic and never branches here.
func outboundFor(name string, spec config.ClientSpec) (map[string]any, error) {
	switch spec.Type {
	case config.TypeTunnel:
		return map[string]any{
			"type":           "direct",
			"tag":            name,
			"bind_interface": spec.Adapter,
		}, nil
	case config.TypeProxy:
		return map[string]any{
			"type":        "socks",
			"tag":         name,
			"server":      "127.0.0.1",
			"server_port": spec.Port,
			// A loopback SOCKS listener answers in <1ms when healthy (median
			// 1.5ms / p95 96ms measured on Karing, guards-recovery.md); the
			// sing-box default of 5s only matters when the listener has
			// wedged, and then every flow's dial hangs 1-3s (Windows loopback
			// connectex gives up on its own) piling up half-open sockets that
			// inflate every per-flow find_process walk (2026-08-30 18:40:
			// 130% CPU). 1s caps the pileup depth while staying ~10x above
			// the healthy p95; host freezes >1s kill the dial either way.
			"connect_timeout": "1s",
		}, nil
	default:
		return nil, fmt.Errorf("unknown type %q", spec.Type)
	}
}

// resolveDefaultOutbound picks the sing-box outbound tag used as route.final.
//
// Priority:
//  1. access_groups.<name>.default if set
//  2. cfg.Routing.Default if set ("direct" | "block" | "via:<client>")
//  3. first tunnel-typed client in the profile (sing-box treats it as the
//     default outbound underlay)
//  4. first proxy-typed client in the profile
//  5. literal "direct"
func resolveDefaultOutbound(cfg *config.Config, profile string, members []string) (string, error) {
	for _, name := range accessGroupNames(cfg) {
		group := cfg.AccessGroups[name]
		if !group.Default {
			continue
		}
		tag, err := mapAccessGroupVia(cfg, group.Via)
		if err != nil {
			return "", fmt.Errorf("access_groups.%s.via: %w", name, err)
		}
		return tag, nil
	}
	if cfg.Routing.Default != "" {
		tag, err := mapOutboundRef(cfg, cfg.Routing.Default)
		if err != nil {
			return "", fmt.Errorf("routing.default: %w", err)
		}
		return tag, nil
	}
	for _, name := range members {
		if cfg.Clients[name].Type == config.TypeTunnel {
			return guardedTag(cfg, name), nil
		}
	}
	for _, name := range members {
		if cfg.Clients[name].Type == config.TypeProxy {
			return guardedTag(cfg, name), nil
		}
	}
	return tagDirect, nil
}

func accessGroupNames(cfg *config.Config) []string {
	names := make([]string, 0, len(cfg.AccessGroups))
	for name := range cfg.AccessGroups {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func mapAccessGroupVia(cfg *config.Config, via string) (string, error) {
	via = config.NormalizeAccessGroupVia(via)
	if via == "" {
		return "", fmt.Errorf("missing access group via")
	}
	return mapOutboundRef(cfg, via)
}

func cleanAccessGroupDomains(in []string) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.TrimSpace(strings.TrimPrefix(d, "*."))
		d = strings.Trim(d, ".")
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}

func cleanStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func cleanBootstrapHost(host string) string {
	return strings.Trim(strings.TrimSpace(host), "[]")
}

func cleanBootstrapDomain(host string) string {
	host = strings.TrimSpace(strings.TrimPrefix(host, "*."))
	host = strings.Trim(host, ".")
	return strings.ToLower(host)
}

// mapOutboundRef converts a YAML outbound reference into a sing-box outbound
// tag. Validation upstream guarantees the reference shape is well-formed and
// any `via:<client>` points at an existing client; this is purely a string
// rewrite.
func mapOutboundRef(cfg *config.Config, ref string) (string, error) {
	switch ref {
	case "direct":
		return tagDirect, nil
	case "block":
		return tagBlock, nil
	}
	if len(ref) > 4 && ref[:4] == "via:" {
		name := ref[4:]
		if _, ok := cfg.Clients[name]; !ok {
			return "", fmt.Errorf("via:<client> references unknown client %q", name)
		}
		// Fail-closed mode routes through the client's selector, so a route
		// stops feeding a dead underlay the moment the supervisor flips it.
		return guardedTag(cfg, name), nil
	}
	// tag:<outbound> targets a raw outbound declared in
	// singbox.overrides.extra_outbounds — the seam that lets ordered
	// routing.rules reference an override outbound (extra_route_rules append
	// at the tail, AFTER the auto process-name bypass, so a destination rule
	// there could never win against a process match).
	if len(ref) > 4 && ref[:4] == "tag:" {
		name := ref[4:]
		if !cfg.HasExtraOutboundTag(name) {
			return "", fmt.Errorf("tag:<outbound> references unknown singbox.overrides.extra_outbounds tag %q", name)
		}
		return name, nil
	}
	return "", fmt.Errorf("invalid outbound reference %q (want direct | block | via:<client> | tag:<extra-outbound>)", ref)
}

// toAnySlice copies a []string into a []any so map[string]any encodes the
// slice with the same JSON shape every time (json.Marshal on []string and
// []any of strings produce identical output, but make the type uniform so
// JSON Patch operations on the slice work without surprises).
// mergeExcludeAddresses combines tun_route_exclude_address with the
// host-CIDR-normalized admin_bypass_hosts, de-duplicated, order-stable
// (explicit excludes first, then admin bypass). Empty result → caller omits
// the field.
func mergeExcludeAddresses(cfg *config.Config) []string {
	seen := map[string]bool{}
	var out []string
	add := func(v string) {
		v = strings.TrimSpace(v)
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, v)
	}
	for _, v := range cfg.SingBox.TUNRouteExcludeAddress {
		add(v)
	}
	for _, v := range cfg.SingBox.AdminBypassCIDRs() {
		add(v)
	}
	return out
}

func toAnySlice(xs []string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}
