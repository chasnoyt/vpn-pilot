package routediag

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"singbox-watchdog/internal/clientmeta"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/winnet"
	"singbox-watchdog/internal/winproc"
)

const (
	LevelInfo = iota
	LevelWarn
	LevelError
)

type Finding struct {
	Level      int
	Field      string
	Message    string
	Suggestion string
	Client     string
}

type Snapshot struct {
	DefaultRoutes []Route
	OwnerRoutes   []Route
	// BroadRoutes carries routes with broad prefixes (IPv4 /1../4, IPv6 /1../8)
	// on any interface. With route_exclude_address (B99) sing-box does NOT
	// install a /1-split or a /0 on its TUN — it installs the complement-CIDR
	// of the excluded set, whose top blocks are broad (0.0.0.0/1, 128.0.0.0/2,
	// 224.0.0.0/3, ...). pilotComplementCoversDefault reads these to recognise
	// TUN ownership the /1-split check is blind to (B101).
	BroadRoutes []Route
	DNS           []DNSInterface
	Adapters      []discover.Adapter
	IPInterfaces  []IPInterface
	NRPT          []NRPTRule
	Processes     []ProcessInfo
	Services      []ServiceInfo
}

type Route struct {
	DestinationPrefix string
	InterfaceAlias    string
	NextHop           string
	RouteMetric       int
	InterfaceMetric   int
	InterfaceIndex    int
}

func (r Route) TotalMetric() int {
	return r.RouteMetric + r.InterfaceMetric
}

type DNSInterface struct {
	InterfaceAlias  string
	ServerAddresses []string
}

type IPInterface struct {
	InterfaceAlias  string
	InterfaceIndex  int
	AddressFamily   string
	InterfaceMetric int
	AutomaticMetric bool
	ConnectionState string
}

type NRPTRule struct {
	DisplayName string
	Namespace   []string
	NameServers []string
}

type ProcessInfo struct {
	Name string
	PID  int
	Path string
}

type ServiceInfo struct {
	Name        string
	DisplayName string
	Status      string
	StartType   string
}

// vpnPattern matches process/service names considered VPN-relevant. Same regex
// the previous PowerShell snapshot script used.
var vpnPattern = regexp.MustCompile(`(?i)karing|v2ray|xray|sing-box|singbox|openvpn|wireguard|amnezia|anyconnect|vpnui|acvpn|cisco|hiddify|throne|happ`)

// Test seams. Production wires winnet/winproc; tests substitute closures.
var (
	ifTableFn          = winnet.IfTable2
	ipForwardTableFn   = winnet.IPForwardTable
	ipInterfaceTableFn = winnet.IPInterfaceTable
	adaptersAddrFn     = winnet.AdaptersAddresses
	nrptRulesFn        = winnet.NRPTRules
	processSnapshotFn  = winproc.Snapshot
	servicesFn         = winproc.Services
)

// LiveSnapshot reads Windows route/DNS ownership signals natively (iphlpapi,
// dnsapi, registry, Toolhelp32, SCM). Per-call cost ~10–15 ms; never spawns
// PowerShell, never goes through WmiPrvSE. The timeout argument is retained
// for caller-side budgeting; the underlying syscalls are kernel-bounded and
// finish well within typical 3 s budgets.
//
// Best-effort by design: per-source failures are absorbed silently — callers
// treat missing data as "unknown", not "broken".
func LiveSnapshot(ctx context.Context, timeout time.Duration) (Snapshot, error) {
	_ = timeout
	if err := ctx.Err(); err != nil {
		return Snapshot{Adapters: discover.Adapters()}, err
	}

	ifRows, _ := ifTableFn()
	routes, _ := ipForwardTableFn()
	ipIfaces, _ := ipInterfaceTableFn()
	adapters, _ := adaptersAddrFn()
	nrpt, _ := nrptRulesFn()
	procs, _ := processSnapshotFn()
	services, _ := servicesFn()

	aliasByIndex := make(map[uint32]string, len(ifRows))
	for _, r := range ifRows {
		aliasByIndex[r.IfIndex] = r.Alias
	}
	metricByIfaceFamily := make(map[ifKey]uint32, len(ipIfaces))
	for _, ip := range ipIfaces {
		metricByIfaceFamily[ifKey{ip.InterfaceIndex, ip.AddressFamily}] = ip.InterfaceMetric
	}

	snap := Snapshot{
		DefaultRoutes: nativeProjectRoutes(routes, aliasByIndex, metricByIfaceFamily, prefixSet(defaultRoutePrefixes)),
		OwnerRoutes:   nativeProjectRoutes(routes, aliasByIndex, metricByIfaceFamily, prefixSet(ownerRoutePrefixes)),
		BroadRoutes:   nativeProjectRoutes(routes, aliasByIndex, metricByIfaceFamily, isBroadPrefix),
		DNS:           nativeProjectDNS(adapters),
		Adapters:      discover.Adapters(),
		IPInterfaces:  nativeProjectIPInterfaces(ipIfaces, aliasByIndex),
		NRPT:          nativeProjectNRPT(nrpt),
		Processes:     nativeProjectProcesses(procs),
		Services:      nativeProjectServices(services),
	}
	if len(snap.OwnerRoutes) == 0 {
		snap.OwnerRoutes = append(snap.OwnerRoutes, snap.DefaultRoutes...)
	}
	return snap, nil
}

type ifKey struct {
	Index  uint32
	Family string
}

var (
	defaultRoutePrefixes = map[string]bool{"0.0.0.0/0": true, "::/0": true}
	ownerRoutePrefixes   = map[string]bool{
		"0.0.0.0/0": true, "::/0": true,
		"0.0.0.0/1": true, "128.0.0.0/1": true,
		"::/1": true, "8000::/1": true,
	}
)

// prefixSet adapts a fixed prefix map to the predicate nativeProjectRoutes wants.
func prefixSet(m map[string]bool) func(string) bool {
	return func(prefix string) bool { return m[prefix] }
}

// isBroadPrefix matches the broad blocks a complement-CIDR TUN install carries
// (IPv4 /1../4, IPv6 /1../8) — enough to establish majority coverage of default
// without capturing the full hundreds-of-routes complement (B101).
func isBroadPrefix(prefix string) bool {
	p, err := netip.ParsePrefix(prefix)
	if err != nil {
		return false
	}
	if p.Addr().Is4() {
		return p.Bits() >= 1 && p.Bits() <= 4
	}
	return p.Bits() >= 1 && p.Bits() <= 8
}

func nativeProjectRoutes(routes []winnet.Route, aliasByIndex map[uint32]string, ifMetrics map[ifKey]uint32, accept func(string) bool) []Route {
	out := make([]Route, 0)
	for _, r := range routes {
		if !accept(r.DestinationPrefix) {
			continue
		}
		family := "IPv4"
		if strings.Contains(r.DestinationPrefix, ":") {
			family = "IPv6"
		}
		nextHop := ""
		if r.NextHop.IsValid() {
			nextHop = r.NextHop.String()
		}
		out = append(out, Route{
			DestinationPrefix: r.DestinationPrefix,
			InterfaceAlias:    aliasByIndex[r.InterfaceIndex],
			NextHop:           nextHop,
			RouteMetric:       int(r.RouteMetric),
			InterfaceMetric:   int(ifMetrics[ifKey{r.InterfaceIndex, family}]),
			InterfaceIndex:    int(r.InterfaceIndex),
		})
	}
	return out
}

func nativeProjectDNS(adapters []winnet.AdapterAddress) []DNSInterface {
	out := make([]DNSInterface, 0, len(adapters))
	for _, a := range adapters {
		if len(a.DnsServers) == 0 {
			continue
		}
		servers := make([]string, 0, len(a.DnsServers))
		for _, s := range a.DnsServers {
			if s.IsValid() {
				servers = append(servers, s.String())
			}
		}
		if len(servers) == 0 {
			continue
		}
		out = append(out, DNSInterface{
			InterfaceAlias:  a.Name,
			ServerAddresses: servers,
		})
	}
	return out
}

func nativeProjectIPInterfaces(rows []winnet.IPInterface, aliasByIndex map[uint32]string) []IPInterface {
	out := make([]IPInterface, 0, len(rows))
	for _, r := range rows {
		alias := aliasByIndex[r.InterfaceIndex]
		if alias == "" || r.InterfaceIndex == 0 {
			continue
		}
		state := "Disconnected"
		if r.Connected {
			state = "Connected"
		}
		out = append(out, IPInterface{
			InterfaceAlias:  alias,
			InterfaceIndex:  int(r.InterfaceIndex),
			AddressFamily:   r.AddressFamily,
			InterfaceMetric: int(r.InterfaceMetric),
			AutomaticMetric: r.AutomaticMetric,
			ConnectionState: state,
		})
	}
	return out
}

func nativeProjectNRPT(rules []winnet.NRPTRule) []NRPTRule {
	out := make([]NRPTRule, 0, len(rules))
	for _, r := range rules {
		if r.DisplayName == "" && len(r.Namespace) == 0 && len(r.NameServers) == 0 {
			continue
		}
		out = append(out, NRPTRule{
			DisplayName: r.DisplayName,
			Namespace:   append([]string(nil), r.Namespace...),
			NameServers: append([]string(nil), r.NameServers...),
		})
	}
	return out
}

func nativeProjectProcesses(procs []winproc.ProcessInfo) []ProcessInfo {
	out := make([]ProcessInfo, 0)
	for _, p := range procs {
		if p.PID == 0 || p.Name == "" {
			continue
		}
		if !vpnPattern.MatchString(p.Name) {
			continue
		}
		out = append(out, ProcessInfo{
			Name: p.Name,
			PID:  int(p.PID),
			Path: p.Path,
		})
	}
	return out
}

func nativeProjectServices(services []winproc.ServiceInfo) []ServiceInfo {
	out := make([]ServiceInfo, 0)
	for _, s := range services {
		if s.Name == "" {
			continue
		}
		if !vpnPattern.MatchString(s.Name) && !vpnPattern.MatchString(s.DisplayName) {
			continue
		}
		out = append(out, ServiceInfo{
			Name:        s.Name,
			DisplayName: s.DisplayName,
			Status:      s.Status,
			StartType:   s.StartType,
		})
	}
	return out
}

func Analyze(cfg *config.Config, profile string, snap Snapshot) []Finding {
	if cfg == nil {
		return nil
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	var out []Finding
	out = append(out, analyzeDefaultRoute(cfg, snap)...)
	out = append(out, analyzeDNSOwner(cfg, snap)...)
	out = append(out, analyzeTunnelClients(cfg, profile, snap)...)
	return out
}

// AnalyzeRoleConflicts detects proxy clients whose own TUN mode is active while
// sing-box is expected to be the single TUN/routing owner. It is observation-only:
// callers may surface the returned findings, but must not mutate client state.
func AnalyzeRoleConflicts(cfg *config.Config, profile string, adapters []discover.Adapter) []Finding {
	if cfg == nil {
		return nil
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	members, ok := cfg.Profiles[profile]
	if !ok {
		return nil
	}
	if !profileHasMixedRoutingContext(cfg, profile, members) {
		return nil
	}
	var out []Finding
	for _, name := range members {
		spec, ok := cfg.Clients[name]
		if !ok || spec.Type != config.TypeProxy {
			continue
		}
		kind := config.NormalizeKind(spec.Kind)
		if !clientmeta.ProxyKindMayHaveClientTUN(kind) {
			continue
		}
		for _, a := range adapters {
			if !adapterUp(a) || !looksLikeClientTUN(a, kind) {
				continue
			}
			out = append(out, Finding{
				Level:  LevelInfo,
				Field:  fmt.Sprintf("clients.%s.kind", name),
				Client: name,
				Message: fmt.Sprintf(
					"%s: proxy client has visible active TUN adapter %q; this is only a conflict when it owns default route or DNS",
					name, a.Name),
				Suggestion: clientmeta.ProxyTUNOffSuggestion(name, spec, a.Name),
			})
		}
	}
	return out
}

func profileHasMixedRoutingContext(cfg *config.Config, profile string, members []string) bool {
	profileClients := make(map[string]struct{}, len(members))
	for _, name := range members {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		profileClients[name] = struct{}{}
	}
	if len(profileClients) > 1 {
		return true
	}

	refs := make(map[string]struct{})
	addPolicyRef := func(ref string) {
		name, ok := outboundClient(ref)
		if !ok {
			return
		}
		if _, active := profileClients[name]; !active {
			return
		}
		refs[name] = struct{}{}
	}
	addPolicyRef(cfg.Routing.Default)
	for _, rule := range cfg.Routing.Rules {
		addPolicyRef(rule.Outbound)
	}
	for _, group := range cfg.AccessGroups {
		addPolicyRef(config.NormalizeAccessGroupVia(group.Via))
	}
	return len(refs) > 1
}

func outboundClient(ref string) (string, bool) {
	ref = strings.TrimSpace(ref)
	if !strings.HasPrefix(ref, "via:") {
		return "", false
	}
	name := strings.TrimSpace(strings.TrimPrefix(ref, "via:"))
	return name, name != ""
}

func analyzeDefaultRoute(cfg *config.Config, snap Snapshot) []Finding {
	bestRoutes := bestDefaultRoutes(snap.DefaultRoutes)
	if len(bestRoutes) == 0 {
		return []Finding{{
			Level:      LevelWarn,
			Field:      "routes.default",
			Message:    "default route owner is unknown",
			Suggestion: "run from an elevated shell and refresh diagnostics; PowerShell could not expose the active default route",
		}}
	}
	out := make([]Finding, 0, len(bestRoutes))
	for _, best := range bestRoutes {
		out = append(out, analyzeDefaultRouteOwner(cfg, snap, best)...)
	}
	return out
}

func analyzeDefaultRouteOwner(cfg *config.Config, snap Snapshot, best Route) []Finding {
	owner := best.InterfaceAlias
	family := defaultRouteFamily(best.DestinationPrefix)
	if cfg.SingBox.ConfigMode == config.SingBoxConfigModeAuto && cfg.SingBox.TUNInterface != "" && sameName(owner, cfg.SingBox.TUNInterface) {
		return []Finding{{
			Level:   LevelInfo,
			Field:   "routes.default",
			Message: fmt.Sprintf("%s routing OK — Windows default goes to Pilot TUN %q", family, owner),
		}}
	}
	if looksLikeSingBox(owner, cfg) {
		return []Finding{{
			Level:   LevelInfo,
			Field:   "routes.default",
			Message: fmt.Sprintf("%s routing OK — Windows default appears to go to Pilot TUN %q", family, owner),
		}}
	}
	if pilotSplitCoversDefault(cfg, snap, best.DestinationPrefix) {
		return []Finding{{
			Level:   LevelInfo,
			Field:   "routes.default",
			Message: fmt.Sprintf("%s routing OK — Pilot owns default via split-half /1; %q /0 secondary", family, owner),
		}}
	}
	if pilotComplementCoversDefault(cfg, snap, best.DestinationPrefix) {
		return []Finding{{
			Level:   LevelInfo,
			Field:   "routes.default",
			Message: fmt.Sprintf("%s routing OK — Pilot owns default via TUN complement routes (route_exclude_address active); %q /0 secondary", family, owner),
		}}
	}
	if vpnLikeAdapter(owner, snap.Adapters) {
		// Tunnel-shape clients legitimately own the default route by metric
		// (B15): sing-box rides on top as backup. Only warn when Pilot has no
		// default route of this family at all — that means the tunnel
		// captured default before Pilot installed its routes.
		if name, ok := tunnelClientForAdapter(cfg, owner); ok {
			if pilotHasBackupDefaultRoute(cfg, snap, best.DestinationPrefix) {
				return []Finding{{
					Level:   LevelInfo,
					Field:   "routes.default",
					Client:  name,
					Message: fmt.Sprintf("%s — %q owns the default route by metric; Pilot is backup (expected for tunnel client %q)", family, owner, name),
				}}
			}
			// IPv6 with a v4-only Pilot TUN is not a re-install problem: Pilot
			// never installs IPv6 routes, so "restart to re-install" is a dead
			// end. State the practical consequence (traffic bypasses Pilot
			// policy) and the actions that actually change it.
			if family == "IPv6" && !tunConfiguresIPv6(cfg) {
				return []Finding{{
					Level:      LevelWarn,
					Field:      "routes.default",
					Client:     name,
					Message:    fmt.Sprintf("IPv6 default route is owned by %q — IPv6-capable traffic exits via %q, bypassing Pilot policy (Pilot TUN has no IPv6)", owner, name),
					Suggestion: fmt.Sprintf("disable IPv6 on %q (Disable-NetAdapterBinding -Name %q -ComponentID ms_tcpip6) or accept IPv6 riding that tunnel", owner, owner),
				}}
			}
			return []Finding{{
				Level:      LevelWarn,
				Field:      "routes.default",
				Client:     name,
				Message:    fmt.Sprintf("%s Pilot route MISSING — %q captured the default route before Pilot started", family, owner),
				Suggestion: "restart Pilot (or reconnect sing-box) so it re-installs its routes",
			}}
		}
		return []Finding{{
			Level:      LevelWarn,
			Field:      "routes.default",
			Message:    fmt.Sprintf("%s default route is currently owned by %q, not the configured sing-box TUN", family, owner),
			Suggestion: "disable full-tunnel/TUN mode in competing clients or reconnect sing-box so it is the single routing owner",
		}}
	}
	return []Finding{{
		Level:      LevelWarn,
		Field:      "routes.default",
		Message:    fmt.Sprintf("%s default route is currently owned by %q", family, owner),
		Suggestion: "verify this is expected; the supervisor expects sing-box to own default interception when it is running",
	}}
}

func analyzeDNSOwner(cfg *config.Config, snap Snapshot) []Finding {
	if len(snap.DNS) == 0 {
		return []Finding{{
			Level:      LevelWarn,
			Field:      "dns.owner",
			Message:    "DNS owner is unknown",
			Suggestion: "run from an elevated shell and refresh diagnostics; PowerShell could not expose DNS server bindings",
		}}
	}
	var out []Finding
	for _, row := range snap.DNS {
		if len(row.ServerAddresses) == 0 {
			continue
		}
		if looksLikeSingBox(row.InterfaceAlias, cfg) {
			out = append(out, Finding{
				Level:   LevelInfo,
				Field:   "dns.owner",
				Message: fmt.Sprintf("DNS servers are bound on sing-box interface %q", row.InterfaceAlias),
			})
			continue
		}
		if vpnLikeAdapter(row.InterfaceAlias, snap.Adapters) {
			if !activeVPNDNSOwner(row.InterfaceAlias, snap) {
				out = append(out, Finding{
					Level:   LevelInfo,
					Field:   "dns.owner",
					Message: fmt.Sprintf("DNS servers are configured on disconnected VPN-like interface %q", row.InterfaceAlias),
				})
				continue
			}
			// DNS pushed by a tunnel-shape client onto its own adapter is
			// by-design (B15) — the tunnel is a deliberate underlay, not a
			// competitor. Warning here told users to turn off a working
			// tunnel's DNS.
			if name, ok := tunnelClientForAdapter(cfg, row.InterfaceAlias); ok {
				out = append(out, Finding{
					Level:   LevelInfo,
					Field:   "dns.owner",
					Client:  name,
					Message: fmt.Sprintf("DNS path: %s DNS via tunnel client %q — by-design", row.InterfaceAlias, name),
				})
				continue
			}
			out = append(out, Finding{
				Level:      LevelWarn,
				Field:      "dns.owner",
				Message:    fmt.Sprintf("DNS path: %s DNS ACTIVE outside Pilot", row.InterfaceAlias),
				Suggestion: "Turn off the competing client's TUN mode and DNS. Keep its system proxy ON.",
			})
		}
	}
	return out
}

// tunnelClientForAdapter returns the Type=tunnel client whose configured
// adapter matches the interface alias. Names are checked in sorted order so
// two clients sharing one adapter (e.g. both Cisco profiles on "Ethernet 2")
// resolve deterministically.
func tunnelClientForAdapter(cfg *config.Config, alias string) (string, bool) {
	if cfg == nil || strings.TrimSpace(alias) == "" {
		return "", false
	}
	names := make([]string, 0, len(cfg.Clients))
	for name := range cfg.Clients {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		spec := cfg.Clients[name]
		if spec.Type == config.TypeTunnel && spec.Adapter != "" && sameName(alias, spec.Adapter) {
			return name, true
		}
	}
	return "", false
}

// pilotHasBackupDefaultRoute reports whether sing-box still has a default
// route of the same family in the table (losing by metric, but present).
func pilotHasBackupDefaultRoute(cfg *config.Config, snap Snapshot, prefix string) bool {
	for _, r := range snap.DefaultRoutes {
		if r.DestinationPrefix == prefix && looksLikeSingBox(r.InterfaceAlias, cfg) {
			return true
		}
	}
	return false
}

func activeVPNDNSOwner(name string, snap Snapshot) bool {
	for _, a := range snap.Adapters {
		if sameName(name, a.Name) {
			return adapterUp(a)
		}
	}
	// If adapter enrichment is unavailable but the interface owns a default
	// route, treat it as active. Otherwise keep the legacy warning behavior for
	// unknown adapters so diagnostics don't silently hide real competing DNS.
	for _, r := range snap.DefaultRoutes {
		if sameName(name, r.InterfaceAlias) {
			return true
		}
	}
	return len(snap.Adapters) == 0
}

func adapterUp(a discover.Adapter) bool {
	if a.Up {
		return true
	}
	status := strings.ToLower(strings.TrimSpace(a.Status))
	return status == "up" || status == "connected"
}

func analyzeTunnelClients(cfg *config.Config, profile string, snap Snapshot) []Finding {
	members, ok := cfg.Profiles[profile]
	if !ok {
		return nil
	}
	bestRoutes := bestDefaultRoutes(snap.DefaultRoutes)
	if len(bestRoutes) == 0 {
		return nil
	}
	var out []Finding
	for _, name := range members {
		spec := cfg.Clients[name]
		if spec.Type != config.TypeTunnel || spec.Adapter == "" {
			continue
		}
		for _, best := range bestRoutes {
			if pilotOwnsDefaultViaTUN(cfg, snap, best.DestinationPrefix) {
				continue
			}
			if sameName(best.InterfaceAlias, spec.Adapter) {
				out = append(out, Finding{
					Level:  LevelInfo,
					Field:  fmt.Sprintf("clients.%s.adapter", name),
					Client: name,
					Message: fmt.Sprintf(
						"tunnel client %q owns the %s default route by metric — Pilot is backup; expected for tunnel clients",
						spec.Adapter, defaultRouteFamily(best.DestinationPrefix)),
					Suggestion: "prefer split-routing in the native VPN client if sing-box should own routing",
				})
			}
		}
	}
	return out
}

func pilotSplitCoversDefault(cfg *config.Config, snap Snapshot, defaultPrefix string) bool {
	switch defaultPrefix {
	case "0.0.0.0/0":
		return ownerRoutesHaveSingBoxPrefixes(cfg, snap.OwnerRoutes, "0.0.0.0/1", "128.0.0.0/1")
	case "::/0":
		return ownerRoutesHaveSingBoxPrefixes(cfg, snap.OwnerRoutes, "::/1", "8000::/1")
	default:
		return false
	}
}

func ownerRoutesHaveSingBoxPrefixes(cfg *config.Config, routes []Route, prefixes ...string) bool {
	for _, prefix := range prefixes {
		found := false
		for _, r := range routes {
			if r.DestinationPrefix == prefix && looksLikeSingBox(r.InterfaceAlias, cfg) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// pilotOwnsDefaultViaTUN reports whether sing-box owns the default route through
// its TUN, by either scheme: the classic /1 split (no excludes) or the
// complement-CIDR install (route_exclude_address set, B99/B101).
func pilotOwnsDefaultViaTUN(cfg *config.Config, snap Snapshot, defaultPrefix string) bool {
	return pilotSplitCoversDefault(cfg, snap, defaultPrefix) ||
		pilotComplementCoversDefault(cfg, snap, defaultPrefix)
}

func hasExcludeAddresses(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	return len(cfg.SingBox.TUNRouteExcludeAddress) > 0 || len(cfg.SingBox.AdminBypassHosts) > 0
}

// pilotComplementCoversDefault recognises the B99 complement-CIDR ownership the
// /1-split check is blind to: when route_exclude_address is set, sing-box drops
// the /1 split and installs the complement of the excluded set on its TUN. The
// broad top blocks of that complement (captured in snap.BroadRoutes) cover the
// bulk of the address space, so >= half coverage on the sing-box TUN means it
// owns default even though the /0 best-route belongs to the physical adapter.
// IPv4 only — IPv6 keeps the /1-split path (route_exclude_address is IPv4 here);
// gated on excludes being configured so a normal /1-split setup is untouched.
func pilotComplementCoversDefault(cfg *config.Config, snap Snapshot, defaultPrefix string) bool {
	if defaultPrefix != "0.0.0.0/0" || !hasExcludeAddresses(cfg) {
		return false
	}
	tunRoutes := make([]Route, 0, len(snap.BroadRoutes))
	for _, r := range snap.BroadRoutes {
		if strings.Contains(r.DestinationPrefix, ":") {
			continue // IPv4 only
		}
		if looksLikeSingBox(r.InterfaceAlias, cfg) {
			tunRoutes = append(tunRoutes, r)
		}
	}
	return ipv4CoverageFraction(tunRoutes) >= 0.5
}

// ipv4CoverageFraction returns the fraction of the IPv4 space [0, 2^32) covered
// by the union of the routes' prefixes (overlaps merged). Used to tell a
// default-covering complement install from a couple of stray broad routes.
func ipv4CoverageFraction(routes []Route) float64 {
	type iv struct{ lo, hi uint64 }
	ivs := make([]iv, 0, len(routes))
	for _, r := range routes {
		lo, hi, ok := ipv4PrefixRange(r.DestinationPrefix)
		if ok {
			ivs = append(ivs, iv{lo, hi})
		}
	}
	if len(ivs) == 0 {
		return 0
	}
	sort.Slice(ivs, func(i, j int) bool { return ivs[i].lo < ivs[j].lo })
	var covered uint64
	curLo, curHi := ivs[0].lo, ivs[0].hi
	for _, v := range ivs[1:] {
		if v.lo > curHi+1 {
			covered += curHi - curLo + 1
			curLo, curHi = v.lo, v.hi
		} else if v.hi > curHi {
			curHi = v.hi
		}
	}
	covered += curHi - curLo + 1
	return float64(covered) / 4294967296.0 // 2^32
}

func ipv4PrefixRange(prefix string) (lo, hi uint64, ok bool) {
	p, err := netip.ParsePrefix(prefix)
	if err != nil || !p.Addr().Is4() {
		return 0, 0, false
	}
	p = p.Masked()
	a := p.Addr().As4()
	base := uint64(a[0])<<24 | uint64(a[1])<<16 | uint64(a[2])<<8 | uint64(a[3])
	size := uint64(1) << uint(32-p.Bits())
	return base, base + size - 1, true
}

func bestDefaultRoutes(routes []Route) []Route {
	out := make([]Route, 0, 2)
	if best := bestDefaultRouteForPrefix(routes, "0.0.0.0/0"); best != nil {
		out = append(out, *best)
	}
	if best := bestDefaultRouteForPrefix(routes, "::/0"); best != nil {
		out = append(out, *best)
	}
	return out
}

func bestDefaultRoute(routes []Route) *Route {
	var candidates []Route
	for _, r := range bestDefaultRoutes(routes) {
		candidates = append(candidates, r)
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].TotalMetric() < candidates[j].TotalMetric()
	})
	return &candidates[0]
}

func bestDefaultRouteForPrefix(routes []Route, prefix string) *Route {
	var candidates []Route
	for _, r := range routes {
		if r.DestinationPrefix == prefix {
			candidates = append(candidates, r)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	sort.SliceStable(candidates, func(i, j int) bool {
		return candidates[i].TotalMetric() < candidates[j].TotalMetric()
	})
	return &candidates[0]
}

func defaultRouteFamily(prefix string) string {
	if prefix == "::/0" {
		return "IPv6"
	}
	return "IPv4"
}

// tunConfiguresIPv6 reports whether the user wired IPv6 into sing-box's TUN
// (an inet6_address on a tun extra_inbound override). Best-effort twin of
// ui.expectIPv6InTun: the auto generator does not emit IPv6 by default, so
// absent an override the Pilot TUN is IPv4-only and an IPv6 default owned by
// another client is a policy bypass, not a missing-route condition.
func tunConfiguresIPv6(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, in := range cfg.SingBox.Overrides.ExtraInbounds {
		if t, _ := in["type"].(string); t == "tun" {
			if v, ok := in["inet6_address"]; ok && v != nil && fmt.Sprint(v) != "" {
				return true
			}
		}
	}
	return false
}

func looksLikeSingBox(name string, cfg *config.Config) bool {
	if name == "" {
		return false
	}
	if cfg != nil && cfg.SingBox.TUNInterface != "" && sameName(name, cfg.SingBox.TUNInterface) {
		return true
	}
	lower := strings.ToLower(name)
	return strings.Contains(lower, "sing-box") || strings.Contains(lower, "singbox")
}

func vpnLikeAdapter(name string, adapters []discover.Adapter) bool {
	for _, a := range adapters {
		if !sameName(name, a.Name) {
			continue
		}
		switch a.Kind {
		case discover.KindWinTun, discover.KindTAP, discover.KindOpenVPN, discover.KindAnyConnect:
			return true
		}
	}
	lower := strings.ToLower(name)
	return strings.Contains(lower, "tun") ||
		strings.Contains(lower, "tap") ||
		strings.Contains(lower, "vpn") ||
		strings.Contains(lower, "anyconnect") ||
		strings.Contains(lower, "openvpn") ||
		strings.Contains(lower, "wireguard")
}

func looksLikeClientTUN(a discover.Adapter, kind string) bool {
	needles := clientmeta.KnownTUNAdapterNeedles(kind)
	if len(needles) == 0 {
		return false
	}
	haystack := strings.ToLower(a.Name + " " + a.Description)
	matched := false
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			matched = true
			break
		}
	}
	if !matched {
		return false
	}
	if a.Kind == discover.KindWinTun || a.Kind == discover.KindTAP {
		return true
	}
	return strings.Contains(haystack, "tun") || strings.Contains(haystack, "wintun")
}

func sameName(a, b string) bool {
	a = strings.TrimSpace(a)
	b = strings.TrimSpace(b)
	return strings.EqualFold(a, b) ||
		(a != "" && b != "" && strings.Contains(strings.ToLower(a), strings.ToLower(b))) ||
		(a != "" && b != "" && strings.Contains(strings.ToLower(b), strings.ToLower(a)))
}
