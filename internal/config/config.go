package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// CurrentSchemaVersion is the config schema version stamped into newly written
// configs. Bump it when a breaking config change ships; migrate() can then
// gate version-specific transforms and eventually replace the alias-based
// migration (see BACKLOG #23). v1 = the first stamped schema.
const CurrentSchemaVersion = 1

type Config struct {
	// SchemaVersion stamps the config format version. Absent/0 in legacy files
	// is treated as "pre-versioning" and defaulted to CurrentSchemaVersion.
	SchemaVersion  int                    `yaml:"version"`
	SingBox        SingBox                `yaml:"singbox"`
	Clients        map[string]ClientSpec  `yaml:"clients"`
	Profiles       map[string][]string    `yaml:"profiles"`
	DefaultProfile string                 `yaml:"default_profile"`
	AccessGroups   map[string]AccessGroup `yaml:"access_groups"`
	Routing        Routing                `yaml:"routing"`
	DNS            DNS                    `yaml:"dns"`
	Probes         Probes                 `yaml:"probes"`
	Security       Security               `yaml:"security"`
	Egress         Egress                 `yaml:"egress"`
	Supervisor     Supervisor             `yaml:"supervisor"`
	Logging        Logging                `yaml:"logging"`
	ClashAPI       ClashAPI               `yaml:"clash_api"`
	NRPT           NRPT                   `yaml:"nrpt"`
	HostFallback   HostFallback           `yaml:"host_fallback"`
	EgressBridge   EgressBridge           `yaml:"egress_bridge"`
	LeakWatch      LeakWatch              `yaml:"leakwatch"`
}

// LeakWatch configures the loopback bypass watcher (internal/leakwatch).
type LeakWatch struct {
	// KnownBypass lists processes that are ALLOWED to reach an underlay's
	// proxy port directly. They still appear in the watcher's snapshot and are
	// logged once when they show up — the point is not to hide them but to
	// keep a deliberate bypass from producing the same alarm as an application
	// that leaked by accident.
	//
	// The machine's failover proxy is the motivating entry: its last leg exists
	// precisely to carry traffic while the pilot is down, so by design it dials
	// the underlay past every routing rule. Alerting on it would train the
	// operator to ignore exactly the finding that matters.
	KnownBypass []KnownBypass `yaml:"known_bypass"`

	// RedirectSystemProxy makes proxyguard repoint a loopback system proxy that
	// aims outside the pilot at one of the pilot's own mixed inbounds, instead
	// of merely reporting it. nil (unset) means off.
	//
	// Off by default because it rewrites a user-visible Windows setting. Worth
	// turning on when an underlay GUI sets the system proxy by itself: such a
	// client rewrites the setting on every core restart, so switching it off
	// is a fight that is lost on the next restart, while pointing it INSIDE
	// the pilot satisfies the GUI and still routes the traffic.
	RedirectSystemProxy *bool `yaml:"redirect_system_proxy"`

	// Enforce closes the connections a bypassing process holds to an underlay
	// port, instead of only reporting them. nil (unset) means off.
	//
	// Off by default, and deliberately so: this is the one place the pilot
	// reaches into a process it does not own, and B16 says detection that acts
	// must earn it. What earns it here is that the alternative does not work --
	// an application that cached an underlay's proxy address keeps its sockets
	// after the system proxy is switched off, and a long-lived one (websocket,
	// HTTP/2) never expires, so the bypass outlives its own cause until the
	// user restarts the application.
	//
	// The action is narrow: the connection is reset, the process is not. It is
	// also self-limiting -- see internal/leakwatch for the guard that refuses
	// to evict while the system proxy still publishes the door (otherwise the
	// client reconnects straight back), and for the attempt cap that turns a
	// bypass which keeps returning into a finding instead of a fight.
	Enforce *bool `yaml:"enforce"`

	// DesktopNotifications controls whether a SEVERE finding also raises a
	// desktop notification. nil (unset) means enabled.
	//
	// On by default because of how this class of finding is discovered: the
	// watcher named a live leak within a minute, and the user learned about it
	// an hour later from a website, because the finding was in the pilot's TUI
	// and the user was in a browser. "Your traffic is leaving outside the VPN
	// right now" is the one thing worth interrupting for.
	//
	// Still a switch: this is the only place the pilot interrupts, and that
	// should be the user's call, not a code edit.
	DesktopNotifications *bool `yaml:"desktop_notifications"`
}

// DesktopNotificationsEnabled reports the effective setting (unset = on).
func (l LeakWatch) DesktopNotificationsEnabled() bool {
	return l.DesktopNotifications == nil || *l.DesktopNotifications
}

// RedirectSystemProxyEnabled reports the effective setting (unset = off).
func (l LeakWatch) RedirectSystemProxyEnabled() bool {
	return l.RedirectSystemProxy != nil && *l.RedirectSystemProxy
}

// EnforceEnabled reports the effective setting (unset = off).
func (l LeakWatch) EnforceEnabled() bool {
	return l.Enforce != nil && *l.Enforce
}

// KnownBypass names one allowed bypass process and why it is allowed. The note
// is carried into the log line, so whoever reads it later sees the reason
// without going back to the config.
type KnownBypass struct {
	Process string `yaml:"process"`
	Note    string `yaml:"note"`
}

// NRPT (Name Resolution Policy Table) is an optional list of namespace →
// DNS-server bindings kept alive by internal/nrptguard. Windows wipes the
// NRPT table on every reboot, so the watchdog re-applies the desired rules
// at startup and every 30s while running. Empty rules = the guard is
// effectively disabled (Acquire is a no-op). Back-compat: legacy configs
// without an `nrpt:` block decode to the zero value.
//
// See internal/nrptguard/guard.go for the runtime contract; see
// .claude/rules/guards-recovery.md for the broader recovery-architecture
// invariants this package satisfies.
type NRPT struct {
	// Rules is the desired set of NRPT entries. Each entry pins one
	// DNS namespace (e.g. `.corp-y.example`) to a list of internal DNS
	// servers (e.g. `192.0.2.53`, `192.0.2.52`). Order is preserved
	// for diagnostic output; matching against existing OS rules is
	// order-independent.
	Rules []NRPTRule `yaml:"rules"`
}

// IsZero reports whether the NRPT block carries any user-supplied data.
// Used by callers (and tests) to decide whether to spin up the guard.
func (n NRPT) IsZero() bool {
	return len(n.Rules) == 0
}

// HostFallback lists names that must stay reachable while DNS does not answer
// for them (internal/hostpin): the pilot remembers the address each name
// resolves to and, when its DNS stops returning one, keeps that address in a
// marked block of the Windows hosts file until DNS answers again. Auto config
// mode only; the names must serve HTTPS on port 443, because the certificate is
// what proves the remembered address still belongs to the name.
type HostFallback struct {
	// Names are exact host names (intranet.corp.example), not suffixes.
	Names []string `yaml:"names"`
}

// NRPTRule is one desired Name Resolution Policy Table entry. Two rules
// are considered equivalent (no Add-DnsClientNrptRule needed) when their
// normalized namespace matches AND their NameServer set matches —
// see internal/nrptguard for the comparison rules.
type NRPTRule struct {
	// Namespace is the suffix-rooted DNS namespace this rule covers
	// (e.g. `.corp-y.example`). The leading dot is canonical for "any
	// hostname under this domain" — the guard normalizes single-host
	// rules (no leading dot) into the same form for comparison.
	Namespace string `yaml:"namespace"`
	// NameServers is the ordered list of DNS server IPs to bind the
	// namespace to. Must be at least one address; the guard treats an
	// empty list as a configuration error and skips the rule with a
	// WARN (matches proxyguard's no-domains-no-op behavior). Order is the
	// Windows resolver's real fallback order and is enforced as written.
	NameServers []string `yaml:"name_servers"`

	// Client gates ClientNameServers on an underlay client's fail-closed
	// verdict (routing.on_client_down: block): while Client is confirmed
	// down those servers leave the rule, and they return on the first Up.
	// Motivation (2026-09-28): after an EMPTY answer (NODATA, e.g. AAAA for
	// an IPv4-only name) the Windows resolver walks the rest of the rule's
	// server list, so every corp resolver that is unreachable while its
	// tunnel is down costs ~5 s per lookup. At least one server must stay
	// outside ClientNameServers (typically the pilot's own TUN DNS), so the
	// rule is only ever updated, never removed.
	Client            string   `yaml:"client"`
	ClientNameServers []string `yaml:"client_name_servers"`
}

// GatedNameServers returns the servers that stay in the rule while Client
// is down: NameServers minus ClientNameServers, order preserved.
func (r NRPTRule) GatedNameServers() []string {
	if r.Client == "" || len(r.ClientNameServers) == 0 {
		return r.NameServers
	}
	gated := make(map[string]bool, len(r.ClientNameServers))
	for _, s := range r.ClientNameServers {
		gated[strings.TrimSpace(s)] = true
	}
	out := make([]string, 0, len(r.NameServers))
	for _, s := range r.NameServers {
		if !gated[strings.TrimSpace(s)] {
			out = append(out, s)
		}
	}
	return out
}

type SingBox struct {
	Path          string `yaml:"path"`
	ConfigMode    string `yaml:"config_mode"`    // auto | manual
	EffectivePath string `yaml:"effective_path"` // auto-only output JSON
	Config        string `yaml:"config"`         // manual-only input JSON
	// ProfileSwitch selects how CmdSwitchProfile applies the new profile to
	// sing-box (auto-only):
	//   - restart (default) — sbgen renders per-profile JSON; switching
	//     regenerates effective.json and restarts sing-box (TUN teardown).
	//   - hot — sbgen renders the union of all profiles' clients plus a
	//     `pilot-egress` selector outbound, so every profile renders
	//     byte-identical JSON; switching flips the selector via the clash_api
	//     (no sing-box restart, TUN stays up). Requires clash_api enabled.
	ProfileSwitch   string   `yaml:"profile_switch"`    // restart | hot
	TUNInterface    string   `yaml:"tun_interface"`     // singular; auto-config source of truth
	TUNStrictRoute  *bool    `yaml:"tun_strict_route"`  // auto-only; nil defaults to true
	TUNRouteAddress []string `yaml:"tun_route_address"` // auto-only; nil = generator default, [] = omit route_address
	// TUNStack selects the sing-box TUN network stack ("stack" in the
	// generated TUN inbound): system | gvisor | mixed. Empty = generator
	// default (system). Primarily a diagnostic knob for B133-class failures:
	// when TCP through the system-stack redirect dies while UDP lives, one
	// restart on gvisor tells whether the redirect layer is what broke (B24).
	// auto-only.
	TUNStack string `yaml:"tun_stack"`
	// TUNRouteExcludeAddress — IPv4/IPv6 CIDR'ы, КОТОРЫЕ TUN-инжектор НЕ
	// захватывает. Нужно для bootstrap-эндпоинтов (например, vpn.corp-x.example),
	// чтобы пакеты к ним шли по обычным Windows-маршрутам, не попадая в
	// собственный TUN и не вызывая loopback-rejection в sing-box.
	// auto-only.
	TUNRouteExcludeAddress []string `yaml:"tun_route_exclude_address"`
	// AdminBypassHosts — управляющие/админ-цели (SSH к собственным VPS и т.п.),
	// которые НЕ должны ходить через sing-box TUN: туннель им не нужен, а его
	// нестабильность (reconnect/смена узла/рестарт процесса) рвёт админ-сессии.
	// Семантически отделено от TUNRouteExcludeAddress (bootstrap-эндпоинты);
	// расширяется в одном месте. Принимает голый IP (→ /32 / /128) или CIDR;
	// генератор складывает их в tun.route_exclude_address, так что auto_route НЕ
	// строит TUN-маршрут → ОС гонит их по физическому шлюзу мимо sing-box.
	// auto-only.
	AdminBypassHosts []string  `yaml:"admin_bypass_hosts"`
	Cleanup          string    `yaml:"cleanup"`           // auto | off
	LogLevel         string    `yaml:"log_level"`         // debug | info | warn | error
	PacketLogPolicy  string    `yaml:"packet_log_policy"` // aggregate | drop | pass
	DNSLogPolicy     string    `yaml:"dns_log_policy"`    // aggregate | drop | pass
	Overrides        Overrides `yaml:"overrides"`         // auto-only

	// Deprecated: replaced by TUNInterface (singular). Migrated in Load() with WARN.
	TUNAdapters []string `yaml:"tun_adapters,omitempty"`
}

// Overrides is an auto-config-only escape hatch for sing-box config bits that
// the generator does not natively express. Populated by J6.
type Overrides struct {
	ExtraInbounds   []map[string]any `yaml:"extra_inbounds"`
	ExtraOutbounds  []map[string]any `yaml:"extra_outbounds"`
	ExtraRouteRules []map[string]any `yaml:"extra_route_rules"`
	ExtraDNSRules   []map[string]any `yaml:"extra_dns_rules"`
	Patches         []JSONPatchOp    `yaml:"patches"`
}

// IsZero reports whether the overrides struct carries any user-supplied data.
// Used by validate() to enforce the "manual config mode rejects overrides" rule.
func (o Overrides) IsZero() bool {
	return len(o.ExtraInbounds) == 0 &&
		len(o.ExtraOutbounds) == 0 &&
		len(o.ExtraRouteRules) == 0 &&
		len(o.ExtraDNSRules) == 0 &&
		len(o.Patches) == 0
}

// JSONPatchOp is one RFC 6902 operation. Wired in J6.
//
// Both yaml and json tags are set: yaml for config.Load (user writes
// singbox.overrides.patches in config.yaml), json for sbgen.applyOverrides
// (marshals the slice back out so evanphx/json-patch can decode it). The
// json tags must match RFC 6902's lowercase field names, and Value is
// omitempty so `op: remove` patches serialize as {"op":"remove","path":...}
// rather than {"op":"remove","path":...,"value":null} — the latter would
// pass but is non-idiomatic.
type JSONPatchOp struct {
	Op    string `yaml:"op" json:"op"`
	Path  string `yaml:"path" json:"path"`
	Value any    `yaml:"value" json:"value,omitempty"`
}

// Routing is the high-level routing policy expressed in YAML.
// Generator (J5) maps this onto sing-box's route.final + route.rules[].
type Routing struct {
	AutoBootstrap bool `yaml:"auto_bootstrap"`
	// AutoProcessBypass is the Cross-VPN-Trampoline safety net. When sing-box
	// owns the default route, packets from VPN client processes (Karing,
	// OpenVPN, …) trying to reach their own broker/peer must NOT be
	// re-routed back through sing-box — otherwise the underlay tunnel cannot
	// stay connected. Since b212 (2026-08-31) this is NOT a `process_name`
	// rule: one process rule makes sing-box 1.11 scan the OS socket table for
	// every new connection (the core of every measured CPU storm), so the
	// generator emits zero process rules. Instead sbgen emits a
	// `{rule_set: pilot-client-endpoints → direct}` rule whose body is a
	// supervisor-maintained local rule-set file — the learned public
	// endpoints of the active profile's client executables (catalog:
	// sbgen.AutoBypassProcessNames, attribution: orchestrator/dynbypass.go;
	// tunnel clients only, private ranges never learned). The rule sits AT
	// THE END of route.rules so destination-specific user rules (e.g.
	// `domain_suffix: corp-y.example → via:openvpn`) win — that's the
	// trampoline property.
	//
	// Tri-state pointer: nil = enabled (safe default), true = explicit opt-in,
	// false = explicit opt-out (users who keep those endpoints in
	// admin_bypass_hosts / their own rules and don't want the learned layer).
	AutoProcessBypass *bool  `yaml:"auto_process_bypass"`
	Default           string `yaml:"default"` // direct | block | via:<client>
	// OnClientDown decides what traffic aimed at an underlay client does while
	// that client's routing surface (proxy port / tunnel adapter) is down.
	//
	//	pass  — the route keeps pointing at the dead client and every connection
	//	        fails at dial time. Routing into a dead underlay is a signalled
	//	        state, not a prevented one (the historical behaviour).
	//	block — fail closed: while the client is down, every route that targets
	//	        it rejects immediately instead of dialling a dead port/adapter.
	//	        No dial storm, and traffic never silently leaves policy.
	//
	// Applies to any client, proxy or tunnel. Implemented as one
	// `pilot-via-<client>` selector per client that the supervisor flips
	// through the clash_api, so a flip never restarts sing-box.
	OnClientDown string      `yaml:"on_client_down"` // pass | block
	Rules        []RouteRule `yaml:"rules"`
}

// IsZero reports whether routing carries any user-supplied data.
//
// OnClientDown counts only when it asks for something: applyDefaults fills
// `pass` into every auto-mode config, so treating that as data would make
// every config's routing block non-empty (and manual mode reject a value it
// never received from the user).
func (r Routing) IsZero() bool {
	return !r.AutoBootstrap && r.AutoProcessBypass == nil && r.Default == "" &&
		(r.OnClientDown == "" || r.OnClientDown == OnClientDownPass) && len(r.Rules) == 0
}

// IsAutoProcessBypassEnabled returns the post-defaults value, treating nil
// as true (the safe default — sing-box's TUN-as-default-route invariant
// requires this bypass for underlay clients to stay healthy).
func (r Routing) IsAutoProcessBypassEnabled() bool {
	if r.AutoProcessBypass == nil {
		return true
	}
	return *r.AutoProcessBypass
}

type RouteRule struct {
	Match    RouteMatch `yaml:"match"`
	Outbound string     `yaml:"outbound"` // direct | block | via:<client> | tag:<extra-outbound>
	// Killswitch (B264) makes the rule's IPv4 ip_cidr networks reachable only
	// through the sing-box TUN: the pilot keeps one Windows Firewall rule
	// (internal/killswitch) that blocks them from every other local address.
	// The firewall rule outlives the pilot, so a VPN client whose server
	// handshake rides this rule cannot fall back to the raw uplink while
	// sing-box is restarting, crashed or not running at all. sing-box itself
	// must never dial these addresses outside the TUN, so the outbound may
	// not be `direct` or a tunnel client (validateKillswitchRule).
	Killswitch bool `yaml:"killswitch,omitempty"`
}

type RouteMatch struct {
	DomainSuffix []string `yaml:"domain_suffix"`
	IPCidr       []string `yaml:"ip_cidr"`
	GeoIP        []string `yaml:"geoip"`
	ProcessName  []string `yaml:"process_name"`
	// RuleSet matches a rule-set declared elsewhere (singbox.overrides.patches
	// adds the local ones). It exists so a rule that
	// MUST outrank the learned client-endpoint bypass can live in
	// routing.rules, which is emitted before that bypass, instead of in
	// overrides.extra_route_rules, which is emitted after it.
	//
	// Why that matters: the learned bypass can absorb the address of an
	// ordinary site — one observed under a proxy client's process while the
	// browser was still leaking through that underlay — and, sitting above the
	// user's rule, send that site out direct. The rule is correct; it simply
	// never gets to run. Rules whose whole
	// point is "this destination leaves from one specific exit" belong above
	// any heuristic.
	RuleSet []string `yaml:"rule_set"`
	// Network restricts the rule to "tcp" or "udp" transport. Empty = both.
	// Sing-box supports this natively since 1.0; sbgen passes the slice through.
	Network []string `yaml:"network"`
	// Port matches the destination port (1..65535). Use for declarative
	// port-based rules (DoH blocking on :443 with domain match, SMTP escape
	// on :25, etc.).
	Port []int `yaml:"port"`
	// PortRange accepts strings in sing-box "<lo>:<hi>" form (e.g. "8000:8100"
	// or open-ended ":1024" / "49152:"). Either bound elided means
	// 1 (lo) / 65535 (hi). Sbgen forwards the literal — sing-box validates.
	PortRange []string `yaml:"port_range"`
}

// AccessGroup is a high-level split-routing bundle. It keeps route targets
// (domains/IPs) and DNS for one access domain together, then sbgen compiles it
// into routing.rules + dns.servers/rules.
type AccessGroup struct {
	Via     string         `yaml:"via"` // client name or via:<client>; empty allowed only when Default is false and no targets
	Default bool           `yaml:"default"`
	Domains []string       `yaml:"domains"`
	IPCidrs []string       `yaml:"ip_cidrs"`
	DNS     AccessGroupDNS `yaml:"dns"`
}

type AccessGroupDNS struct {
	Servers []string `yaml:"servers"`
}

// DNS is the high-level DNS policy expressed in YAML.
type DNS struct {
	Servers []DNSServer `yaml:"servers"`
	Rules   []DNSRule   `yaml:"rules"`
	// ForceSystemResolver (B50.2, opt-in) makes the generator emit reject
	// rules for well-known public DoH/DoT endpoints (dns.google,
	// cloudflare-dns.com, 1.1.1.1:443/853, …). Browsers with DNS-over-HTTPS
	// enabled silently bypass split-DNS; blocking their resolvers forces a
	// clean fallback to the system resolver that sing-box owns. Auto config
	// mode only.
	ForceSystemResolver bool `yaml:"force_system_resolver"`
}

// IsZero reports whether DNS carries any user-supplied data.
func (d DNS) IsZero() bool {
	return len(d.Servers) == 0 && len(d.Rules) == 0
}

type DNSServer struct {
	Tag     string `yaml:"tag"`
	Address string `yaml:"address"`
	Detour  string `yaml:"via"` // YAML: direct | block | <client> | tag:<extra-outbound>; internal: direct | block | via:<client> | tag:<extra-outbound>
}

type DNSRule struct {
	DomainSuffix []string `yaml:"domain_suffix"`
	Server       string   `yaml:"server"` // matches DNSServer.Tag
}

// Probes describes high-level access expectations. The runtime probe layer
// turns these hints into concrete TCP / DNS / HTTPS / proxy / adapter-bound
// checks; probe failures are diagnostic signals and never change activator
// state directly.
type Probes struct {
	Enabled                bool          `yaml:"enabled"`
	Level                  string        `yaml:"level"` // basic | full
	DiscoverFromVPNConfigs bool          `yaml:"discover_from_vpn_configs"`
	Interval               time.Duration `yaml:"interval"`
	Timeout                time.Duration `yaml:"timeout"`
	Access                 ProbeAccess   `yaml:"access"`
}

func (p Probes) IsZero() bool {
	return !p.Enabled &&
		p.Level == "" &&
		!p.DiscoverFromVPNConfigs &&
		p.Interval == 0 &&
		p.Timeout == 0 &&
		p.Access.IsZero()
}

type ProbeAccess struct {
	PublicInternet bool                 `yaml:"public_internet"`
	Corporate      ProbeCorporateAccess `yaml:"corporate"`
}

func (a ProbeAccess) IsZero() bool {
	return !a.PublicInternet && a.Corporate.IsZero()
}

type ProbeCorporateAccess struct {
	Enabled bool     `yaml:"enabled"`
	Domains []string `yaml:"domains"`
	URLs    []string `yaml:"urls"`
	IPs     []string `yaml:"ips"`
}

func (c ProbeCorporateAccess) IsZero() bool {
	return !c.Enabled && len(c.Domains) == 0 && len(c.URLs) == 0 && len(c.IPs) == 0
}

// Security holds optional hardening diagnostics around third-party VPN
// clients. These checks are observation-only unless a future stage explicitly
// adds enforcement.
type Security struct {
	EgressAudit EgressAudit `yaml:"egress_audit"`
}

func (s Security) IsZero() bool {
	return s.EgressAudit.IsZero()
}

// EgressAudit watches outbound TCP endpoints opened by selected VPN client
// processes. It never blocks traffic; unknown endpoints become RuntimeAlert
// findings so the user can build a trusted allowlist.
type EgressAudit struct {
	Enabled  bool                         `yaml:"enabled"`
	Mode     string                       `yaml:"mode"` // learn
	Interval time.Duration                `yaml:"interval"`
	Timeout  time.Duration                `yaml:"timeout"`
	Clients  map[string]EgressAuditPolicy `yaml:"clients"`
}

func (a EgressAudit) IsZero() bool {
	return !a.Enabled && a.Mode == "" && a.Interval == 0 && a.Timeout == 0 && len(a.Clients) == 0
}

type EgressAuditPolicy struct {
	Allow []EgressEndpoint `yaml:"allow"`
}

type EgressEndpoint struct {
	Address string `yaml:"address"` // IP or CIDR
	Port    int    `yaml:"port"`
}

// Egress is the observation-only egress visibility configuration. The watchdog
// process routes through sing-box's TUN (by virtue of strict_route + split-/1
// default), so an outbound HTTPS GET to a public IP-info service reports the
// public IP/country/ASN as observed from the active exit. A separate IPv6
// probe surfaces IPv6 leaks. The visibility never blocks traffic or restarts
// clients; on confirmed leaks the monitor emits a RuntimeAlert only.
type Egress struct {
	Enabled       bool          `yaml:"enabled"`
	Interval      time.Duration `yaml:"interval"`
	Timeout       time.Duration `yaml:"timeout"`
	IPv6LeakCheck bool          `yaml:"ipv6_leak_check"`
	PrimaryURL    string        `yaml:"primary_url"` // optional override for the primary IP-info endpoint
	V6URL         string        `yaml:"v6_url"`      // optional override for the IPv6 leak probe endpoint

	// ExpectByProfile declares the expected public-egress geo per profile
	// (QW4). When the observed exit country/ASN for the active profile does
	// not match, the watchdog raises an observation-only RuntimeAlert
	// (egress.geo_mismatch) — e.g. a profile that must exit in one country
	// but is currently showing the local ISP's geo. Observation-only;
	// never blocks traffic.
	ExpectByProfile map[string]EgressExpect `yaml:"expect_by_profile"`

	// Direct probes the *unmanaged* (direct, mimo-proxy) path: DNS resolve +
	// TCP connect to a canary host, dialled outside the TUN via the physical
	// interface route. It answers "is the ISP link itself alive?" so that a
	// dead egress can be attributed to the underlay (ISP down) vs the tunnel
	// (server/proxy down). Observation-only, like the rest of egress.
	Direct EgressDirect `yaml:"direct"`
}

// EgressDirect configures the direct (unmanaged-path) canary probe. Zero
// values inherit the defaults applyDefaults fills in: host
// "www.gstatic.com:443", timeout 2s, interval = egress.interval (else 5m).
//
// Those literals duplicate egress.DefaultDirectHost / DefaultDirectTimeout by
// necessity — internal/egress reaches this package through internal/events, so
// importing it here would close an import cycle. The config values are the
// effective ones: every runtime caller reads them off the loaded config, and
// the egress constants only apply to a prober built with zero arguments. Keep
// the two in step, and keep this note when editing either.
type EgressDirect struct {
	Enabled  bool          `yaml:"enabled"`
	Host     string        `yaml:"host"`     // canary "host[:port]", port defaults to 443
	Timeout  time.Duration `yaml:"timeout"`  // per-stage (DNS, TCP) timeout
	Interval time.Duration `yaml:"interval"` // 0 = default 5m; re-probes immediately on profile switch
}

// IsZero reports whether the direct-probe block carries any user-supplied data.
func (d EgressDirect) IsZero() bool {
	return !d.Enabled && d.Host == "" && d.Timeout == 0 && d.Interval == 0
}

// EgressExpect is the expected exit geo for one profile. Either field may be
// empty (only the set ones are checked). Country is ISO-3166-1 alpha-2 (e.g.
// "RU"); ASN is the "AS####" form ipinfo returns.
type EgressExpect struct {
	Country string `yaml:"country"`
	ASN     string `yaml:"asn"`
}

// IsZero reports whether egress carries any user-supplied data.
func (e Egress) IsZero() bool {
	return !e.Enabled && e.Interval == 0 && e.Timeout == 0 && !e.IPv6LeakCheck &&
		e.PrimaryURL == "" && e.V6URL == "" && len(e.ExpectByProfile) == 0 &&
		e.Direct.IsZero()
}

// ClientSpec describes one VPN client. RunBy-specific fields are validated in
// validate(); unused fields for a given run_by are ignored (but a future
// activator that depends on them may error at construction time).
type ClientSpec struct {
	RunBy string `yaml:"run_by"` // user | master | cli
	Type  string `yaml:"type"`   // tunnel | proxy
	Kind  string `yaml:"kind"`   // v2rayn | karing | hiddify | throne | happ | cisco | openvpn | amneziawg | generic — diagnostic only
	Color string `yaml:"color"`  // optional UI color name for client-associated blocks

	deprecatedModeUsed bool

	// master run_by
	Path string   `yaml:"path"`
	Args []string `yaml:"args"`

	// tunnel type: declared adapter name (matched against net.Interfaces())
	Adapter string `yaml:"adapter"`

	// proxy type: local TCP port to probe
	Port int `yaml:"port"`

	// proxy type: other local ports the same client listens on. The pilot never
	// dials them — they are declared so leakwatch can watch them, because every
	// one of them is a door out of the machine that bypasses routing.rules
	// entirely. Karing, for example, also exposes a direct-egress port and a
	// rule-based port next to the one the pilot uses; an application that
	// cached any of those addresses leaves through the underlay's own exit and
	// nothing in the pilot sees it. Loopback cannot be captured by the TUN and
	// Windows Firewall does not filter it, so observing these ports is the only
	// available control.
	SiblingPorts []int `yaml:"sibling_ports"`

	// master run_by stop strategy
	Stop            string        `yaml:"stop"` // ctrl_break | kill
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`

	// cli run_by
	CLI            string   `yaml:"cli"`
	ConnectArgs    []string `yaml:"connect_args"`
	DisconnectArgs []string `yaml:"disconnect_args"`
	// ReconnectArgs drop the LIVE session so the connect that follows builds a
	// fresh one: tunnel-health recovery and [n] on an Up client run them, then
	// connect_args. Empty = disconnect_args. Needed when disconnect_args only
	// release the client on pilot exit and keep the session (OpenVPN
	// `-Release`): a "reconnect" through them would reconnect nothing — the
	// connect tool sees the session up and exits 0.
	ReconnectArgs []string `yaml:"reconnect_args"`

	// Profile value interpolated into args / connect_args as "{{profile}}".
	Profile string `yaml:"profile"`

	// Client availability
	AdapterWatcher bool          `yaml:"adapter_watcher"`
	WaitForUp      time.Duration `yaml:"wait_for_up"`

	// Hint is free-form text shown in the TUI "Actions needed" panel when the
	// adapter/port is Down or Degraded. Primary use: tell the user which
	// native GUI to launch and which profile to connect to (run_by=user).
	// Optional; when empty the activator synthesizes a default from
	// run_by/type/adapter/port.
	Hint string `yaml:"hint"`

	// OnDown is the per-client fallback for fail-closed routing
	// (routing.on_client_down: block). See ClientOnDown.
	OnDown ClientOnDown `yaml:"on_down"`
}

// ClientOnDown is the per-client fallback for fail-closed routing
// (routing.on_client_down: block). While the client's routing surface is
// confirmed down, the supervisor points the client's `pilot-via-<client>`
// selector at Outbound instead of `block`, and — when DNS names a
// dns.servers[].tag — the names that split-resolve through servers reached
// via this client are answered by that server instead (an armed local
// rule-set ahead of the user dns.rules). Both moves follow the same debounced
// Up/Down verdict as the block flip and reverse on the first Up.
//
// Outbound uses the routing.rules grammar minus `direct`: `via:<other
// client>` or `tag:<extra-outbound>`. `direct` is refused on purpose — a
// fallback is another policy exit, never the raw ISP link (the same reason
// routing.on_client_down has no direct value).
type ClientOnDown struct {
	Outbound string `yaml:"outbound"` // via:<other client> | tag:<extra-outbound>
	DNS      string `yaml:"dns"`      // dns.servers[].tag answering this client's split-DNS names while it is down
}

// IsZero reports whether no fallback is configured.
func (o ClientOnDown) IsZero() bool { return o.Outbound == "" && o.DNS == "" }

type clientSpecYAML struct {
	RunBy string `yaml:"run_by"`
	Mode  string `yaml:"mode"`
	Type  string `yaml:"type"`
	Kind  string `yaml:"kind"`
	Color string `yaml:"color"`

	Path string   `yaml:"path"`
	Args []string `yaml:"args"`

	Adapter      string `yaml:"adapter"`
	Port         int    `yaml:"port"`
	SiblingPorts []int  `yaml:"sibling_ports"`

	Stop            string        `yaml:"stop"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`

	CLI            string   `yaml:"cli"`
	ConnectArgs    []string `yaml:"connect_args"`
	DisconnectArgs []string `yaml:"disconnect_args"`
	ReconnectArgs  []string `yaml:"reconnect_args"`

	Profile string `yaml:"profile"`

	AdapterWatcher bool          `yaml:"adapter_watcher"`
	WaitForUp      time.Duration `yaml:"wait_for_up"`
	Hint           string        `yaml:"hint"`
	OnDown         ClientOnDown  `yaml:"on_down"`
}

func (s *ClientSpec) UnmarshalYAML(value *yaml.Node) error {
	var raw clientSpecYAML
	if err := value.Decode(&raw); err != nil {
		return err
	}
	runBy := NormalizeRunBy(raw.RunBy)
	modeRunBy := NormalizeRunBy(raw.Mode)
	if runBy != "" && modeRunBy != "" && runBy != modeRunBy {
		return fmt.Errorf("run_by %q conflicts with deprecated mode %q", raw.RunBy, raw.Mode)
	}
	if runBy == "" {
		runBy = modeRunBy
	}
	*s = ClientSpec{
		RunBy:              runBy,
		Type:               raw.Type,
		Kind:               raw.Kind,
		Color:              raw.Color,
		deprecatedModeUsed: raw.Mode != "",
		Path:               raw.Path,
		Args:               raw.Args,
		Adapter:            raw.Adapter,
		Port:               raw.Port,
		SiblingPorts:       raw.SiblingPorts,
		Stop:               raw.Stop,
		ShutdownTimeout:    raw.ShutdownTimeout,
		CLI:                raw.CLI,
		ConnectArgs:        raw.ConnectArgs,
		DisconnectArgs:     raw.DisconnectArgs,
		ReconnectArgs:      raw.ReconnectArgs,
		Profile:            raw.Profile,
		AdapterWatcher:     raw.AdapterWatcher,
		WaitForUp:          raw.WaitForUp,
		Hint:               raw.Hint,
		OnDown:             raw.OnDown,
	}
	return nil
}

type Supervisor struct {
	// FixedClients keeps runtime discovery from appending clients to this config.
	FixedClients bool `yaml:"fixed_clients,omitempty"`

	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
	MaxRestarts     int           `yaml:"max_restarts"`
	RestartWindow   time.Duration `yaml:"restart_window"`

	// FrozenRetryMax caps the delay between automatic attempts of a frozen
	// run_by=master/cli client (and of sing-box itself). A client that hit
	// MaxRestarts within RestartWindow waits 1m, 1m, 2m, 3m, 5m, 8m, … (the
	// Fibonacci series) between single attempts, never longer than this cap.
	// 0 = DefaultFrozenRetryMax; negative = no automatic attempts, Frozen waits
	// for a manual restart (the pre-B176 behaviour).
	FrozenRetryMax time.Duration `yaml:"frozen_retry_max,omitempty"`

	// TUNGuard — Wintun Conflict Guard configuration (formerly Karing TUN
	// Guard). Disables conflicting TUN/Wintun adapters for the lifetime
	// of the watchdog. See internal/wintunguard and
	// docs/dev/PLAN.WINTUN-CONFLICT-GUARD.md.
	TUNGuard TUNGuard `yaml:"tun_guard"`

	// RouteArbitration controls how the watchdog reacts when a competing
	// adapter hijacks the default route from sing-box mid-session
	// (B49 / docs/dev/PLAN.DNS-AGGRESSIVE.md):
	//   "passive"  (default) — observe + WARN only; never mutates OS state.
	//   "active"   — tiered escalation for proxy-self-tun competitors
	//                (boost sing-box TUN metric, then Disable the rogue TUN);
	//                full third-party VPNs are never disabled.
	//   "disabled" — no arbitration findings acted on at all (warn-only,
	//                same surface as passive but explicit opt-out).
	// Default "passive" means NO behavior change until the user opts in —
	// matching the post-B16 auto-recovery safety principle (alert-only first).
	RouteArbitration string `yaml:"route_arbitration"`

	// AutoStopOnRouteConflict, when true AND RouteArbitration=="active",
	// lets the watchdog STOP sing-box if a full third-party VPN holds the
	// default route for 20+ seconds (capitulation, not aggression). Default
	// false: a full-VPN handover only WARNs.
	AutoStopOnRouteConflict bool `yaml:"auto_stop_on_route_conflict"`

	// AdapterWatchMode selects which adapter-watcher implementation the
	// process-wide watcher (process.WatchAdapter / WatchAdapterUp) uses.
	// Values:
	//   "auto"  (default) try the event-driven Windows kernel notification
	//                     source (iphlpapi!NotifyIpInterfaceChange); fall
	//                     back to polling on registration failure.
	//   "event"           force event-driven; fail startup if unavailable
	//                     (debug-only; not for production configs).
	//   "poll"            force polling — the legacy pre-B81 behaviour. Use
	//                     as a rollback knob if event-driven misbehaves.
	// Empty = auto. See docs/dev/PLAN.EVENT-DRIVEN-WATCHERS.md (B81).
	AdapterWatchMode string `yaml:"adapter_watch_mode,omitempty"`

	// OfflineGate pauses work that cannot succeed while the host has no
	// internet uplink: run_by=cli reconnect attempts (each one spawns a shell
	// and WMI queries), network probes and tunnel-health DNS probes. The
	// uplink verdict has two layers (internal/uplink): "no adapter with an
	// IPv4 default gateway" (OS state, certain) and "uplink present, but a TCP
	// probe pinned to it reaches none of the public targets" (active probe).
	// Values:
	//   "off"              no uplink tracking at all.
	//   "observe"          track and log verdicts; pause nothing.
	//   "link"   (default) pause on the OS-state verdict only; the probe
	//                      verdict is logged as "would pause".
	//   "full"             pause on either verdict.
	// Paused CLI clients still get one attempt every 5 minutes and reconnect
	// immediately when the uplink returns.
	OfflineGate string `yaml:"offline_gate,omitempty"`

	// TunnelRecovery decides what tunnel-health does when a type=tunnel
	// client's data plane is confirmed dead — adapter Up, nothing crosses it
	// (2026-11-02: a Cisco session kept its adapter Up for 8 hours while its
	// virtual gateway stopped answering ARP). Values:
	//   "reconnect" (default) drop the session and connect again through the
	//                         client's own activator (run_by=cli: reconnect_args
	//                         or disconnect_args, then connect_args; run_by=master:
	//                         process restart). At most one attempt per 10 min
	//                         and 3 per hour per client; run_by=user clients
	//                         only get the alert.
	//   "alert"               detect, show and alert; never act.
	// Owner-approved 2026-11-02.
	TunnelRecovery string `yaml:"tunnel_recovery,omitempty"`

	// TunnelCheckInterval is the background re-check of an Up tunnel's data
	// plane. The primary triggers are event-driven (LinkUp, and sing-box
	// timing out on a destination routed through the client); this tick
	// keeps the card honest while nothing uses the tunnel. 0 = 5m; negative
	// = triggers only.
	TunnelCheckInterval time.Duration `yaml:"tunnel_check_interval,omitempty"`

	// Deprecated: moved to SingBox.TUNInterface (singular). Old configs still
	// parse; value is folded by migrate() with a warning.
	TUNAdapters []string `yaml:"tun_adapters"`
}

// RouteArbitration modes for Supervisor.RouteArbitration.
const (
	RouteArbitrationPassive  = "passive"
	RouteArbitrationActive   = "active"
	RouteArbitrationDisabled = "disabled"
)

// AdapterWatchMode values for Supervisor.AdapterWatchMode. Empty string in a
// loaded config is normalised to AdapterWatchModeAuto by applyDefaults.
const (
	AdapterWatchModeAuto  = "auto"
	AdapterWatchModeEvent = "event"
	AdapterWatchModePoll  = "poll"
)

// DefaultFrozenRetryMax is Supervisor.FrozenRetryMax when the config leaves it
// unset: a frozen client is retried at least once an hour.
const DefaultFrozenRetryMax = time.Hour

// minFrozenRetryMax keeps a positive cap from turning the frozen series into a
// tight retry loop: below the series' 1-minute unit every wait would equal the
// cap.
const minFrozenRetryMax = time.Minute

// OfflineGate values for Supervisor.OfflineGate. Empty string in a loaded
// config is normalised to OfflineGateLink by applyDefaults.
const (
	OfflineGateOff     = "off"
	OfflineGateObserve = "observe"
	OfflineGateLink    = "link"
	OfflineGateFull    = "full"
)

// TunnelRecovery values for Supervisor.TunnelRecovery. Empty string in a
// loaded config is normalised to TunnelRecoveryReconnect by applyDefaults.
const (
	TunnelRecoveryReconnect = "reconnect"
	TunnelRecoveryAlert     = "alert"
)

// DefaultTunnelCheckInterval is Supervisor.TunnelCheckInterval when unset.
const DefaultTunnelCheckInterval = 5 * time.Minute

// minTunnelCheckInterval keeps a positive interval from turning the
// background check into a probe storm.
const minTunnelCheckInterval = 30 * time.Second

// TUNGuard configures the Wintun Conflict Guard. Hardcoded defaults
// inside internal/wintunguard cover the canonical case (Karing's own
// TUN when kind:karing is in active profile). ExtraAdapters lets the
// user name additional adapters to hold Disabled — typical examples:
// stale Yggdrasil Network adapter, unused v2rayN/Hiddify TUN, etc.
type TUNGuard struct {
	// ExtraAdapters — adapter names (as Get-NetAdapter -Name expects)
	// to disable for the watchdog session in addition to hardcoded
	// defaults. Empty by default.
	ExtraAdapters []string `yaml:"extra_adapters"`
}

type Logging struct {
	File       string `yaml:"file"`
	MaxSizeMB  int    `yaml:"max_size_mb"`
	MaxBackups int    `yaml:"max_backups"`

	// RawFile preserves the user-supplied (or default-filled) File value
	// BEFORE applyDefaults absolutizes it. Doctor reads this to surface a
	// WARN on originally-relative paths — File alone always looks absolute
	// in production because applyDefaults rewrites it. Not serialized to
	// YAML (no tag); populated only by applyDefaults. (B70 follow-up.)
	RawFile string `yaml:"-"`
}

// ClashAPI controls sing-box's read-only clash_api experimental block.
//
// Enabled is a tri-state pointer:
//   - nil   — defaults to true (enabled). applyDefaults fills BoolPtr(true).
//   - true  — emit experimental.clash_api with external_controller from URL.
//   - false — skip emission; sbgen does not write the block.
//
// URL holds the watchdog-side address used both to seed
// experimental.clash_api.external_controller (host:port form is extracted)
// and as the base URL for the read-only probe in internal/probe/clash.go.
// Default http://127.0.0.1:9090 keeps the controller bound to localhost.
// Secret, when set, is propagated to sing-box and sent via Authorization
// Bearer header by the probe.
type ClashAPI struct {
	Enabled *bool  `yaml:"enabled"`
	URL     string `yaml:"url"`
	Secret  string `yaml:"secret"`
}

// IsEnabled returns the post-defaults value, treating nil as true.
func (c ClashAPI) IsEnabled() bool {
	if c.Enabled == nil {
		return true
	}
	return *c.Enabled
}

// HostPort extracts the host:port form expected by sing-box's
// experimental.clash_api.external_controller field. Returns the URL host
// (with port if explicit) when parseable; otherwise the URL unchanged so
// callers can pass through user-supplied bind specs like "0.0.0.0:9090".
func (c ClashAPI) HostPort() string {
	raw := strings.TrimSpace(c.URL)
	if raw == "" {
		return ""
	}
	if !strings.Contains(raw, "://") {
		return raw
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// EgressBridge is the optional watchdog-native HTTP-CONNECT proxy front (B111).
// Clients point an HTTP(S)_PROXY at Listen; each CONNECT is tunnelled to
// sing-box's HTTP inbound (Upstream) so traffic rides full vpn-pilot routing.
// The listener lives and dies with the watchdog, not with sing-box: a brief
// sing-box restart is ridden out by retrying the upstream dial up to
// HoldTimeout (readiness-hold-through). Past HoldTimeout the bridge fails closed
// (502, no direct leak) unless Fallback (a SOCKS5 underlay) is set for explicit
// fail-open continuity. Disabled by default.
//
// Port contract: run the bridge on the public port (e.g. 127.0.0.1:18080) and
// move sing-box's own HTTP inbound to a private port (Upstream, e.g. :18082) so
// the only public proxy contract is pilot-owned. See docs/dev/PLAN.EGRESS-BRIDGE.md.
type EgressBridge struct {
	Enabled     bool          `yaml:"enabled"`
	Listen      string        `yaml:"listen"`
	Upstream    string        `yaml:"upstream"`
	HoldTimeout time.Duration `yaml:"hold_timeout"`
	Fallback    string        `yaml:"fallback"`
	Standby     Standby       `yaml:"standby"`

	// AllowFrom scopes who may use the bridge when it is bound anywhere but
	// loopback. The bridge is an UNAUTHENTICATED HTTP CONNECT proxy into the
	// machine's underlays: on a loopback bind only local processes reach it,
	// but the moment it listens on 0.0.0.0 (the WSL provisioning shape, B114.3)
	// every peer that can route to this host can CONNECT anywhere through the
	// corporate tunnels. So a non-loopback listen without this list is refused
	// at load rather than served (B120.b) — the scope is the authentication.
	//
	// Entries are CIDRs ("172.24.160.0/20"); loopback peers are always allowed
	// and need no entry. A consumer's subnet is the intended value:
	// wslintegration.Plan.Subnet derives exactly that for WSL.
	AllowFrom []string `yaml:"allow_from"`
}

// Standby is the floating second front: an address another process normally
// owns, which this watchdog serves whenever that process is not listening.
//
// It exists because a consumer's HTTP(S)_PROXY holds exactly one host:port, so
// the owner of that socket is a single point of failure and the client cannot
// fail over by itself. Two independent processes able to serve the same
// address is the only redundancy such a consumer can get.
type Standby struct {
	// Listen is the shared address. Empty disables the standby front.
	Listen string `yaml:"listen"`
	// OwnerBeacon is the preferred owner's OWN address — the one only it can
	// hold. While it answers, the shared address is handed back to it. Empty
	// means "never hand back": the watchdog keeps the address until it exits.
	OwnerBeacon string `yaml:"owner_beacon"`
	// ProbeInterval paces bind attempts and beacon polls (default 1s).
	ProbeInterval time.Duration `yaml:"probe_interval"`
	// HandbackAfter is how many consecutive live beacon answers trigger a
	// handback (default 3).
	HandbackAfter int `yaml:"handback_after"`
}

// IsEnabled reports whether the standby front should run.
func (s Standby) IsEnabled() bool { return strings.TrimSpace(s.Listen) != "" }

// IsEnabled reports whether the bridge should run: explicitly enabled with both
// a listen address and an upstream to tunnel to.
func (e EgressBridge) IsEnabled() bool {
	return e.Enabled &&
		strings.TrimSpace(e.Listen) != "" &&
		strings.TrimSpace(e.Upstream) != ""
}

// Known enum values.
const (
	RunByUser   = "user"
	RunByMaster = "master"
	RunByCLI    = "cli"

	TypeTunnel = "tunnel"
	TypeProxy  = "proxy"

	StopCtrlBreak = "ctrl_break"
	StopKill      = "kill"

	// SingBox config modes.
	SingBoxConfigModeAuto   = "auto"
	SingBoxConfigModeManual = "manual"

	// singbox.profile_switch values (auto config mode only).
	ProfileSwitchRestart = "restart"
	ProfileSwitchHot     = "hot"

	// routing.on_client_down values (auto config mode only).
	OnClientDownPass  = "pass"
	OnClientDownBlock = "block"

	// TUN cleanup policy.
	CleanupAuto = "auto"
	CleanupOff  = "off"

	SingBoxLogDebug = "debug"
	SingBoxLogInfo  = "info"
	SingBoxLogWarn  = "warn"
	SingBoxLogError = "error"

	PacketLogAggregate = "aggregate"
	PacketLogDrop      = "drop"
	PacketLogPass      = "pass"

	DNSLogAggregate = "aggregate"
	DNSLogDrop      = "drop"
	DNSLogPass      = "pass"

	// singbox.tun_stack values (auto config mode only); "" = generator default.
	TUNStackSystem = "system"
	TUNStackGvisor = "gvisor"
	TUNStackMixed  = "mixed"

	// ClientSpec.Kind values. Empty kind == KindGeneric; doctor heuristics
	// branch on the rest. Generator and validator never read kind.
	KindV2rayN    = "v2rayn"
	KindKaring    = "karing"
	KindHiddify   = "hiddify"
	KindThrone    = "throne"
	KindHapp      = "happ"
	KindCisco     = "cisco"
	KindOpenVPN   = "openvpn"
	KindAmneziaWG = "amneziawg"
	KindGeneric   = "generic"

	ClientColorBlack         = "black"
	ClientColorRed           = "red"
	ClientColorGreen         = "green"
	ClientColorYellow        = "yellow"
	ClientColorBlue          = "blue"
	ClientColorMagenta       = "magenta"
	ClientColorCyan          = "cyan"
	ClientColorWhite         = "white"
	ClientColorBrightBlack   = "brightblack"
	ClientColorBrightRed     = "brightred"
	ClientColorBrightGreen   = "brightgreen"
	ClientColorBrightYellow  = "brightyellow"
	ClientColorBrightBlue    = "brightblue"
	ClientColorBrightMagenta = "brightmagenta"
	ClientColorBrightCyan    = "brightcyan"
	ClientColorBrightWhite   = "brightwhite"

	ProbeLevelBasic = "basic"
	ProbeLevelFull  = "full"

	EgressAuditModeLearn = "learn"
)

// DefaultEffectivePath is where the auto-mode generator writes the rendered
// sing-box JSON when the user leaves singbox.effective_path empty. Lives next
// to the bundled sing-box binary so the deployed layout stays self-contained.
const DefaultEffectivePath = "./sing-box/sing-box.effective.json"

// DefaultTUNInterface is the auto-mode default for singbox.tun_interface.
const DefaultTUNInterface = "VPN Pilot (sing-box-tun)"

func BoolPtr(v bool) *bool {
	return &v
}

// Load reads and validates a YAML config. It returns the parsed config, a
// slice of non-fatal warnings (e.g. deprecated-field migrations), and a fatal
// error. Callers should surface warnings via the logger after it is built.
func Load(path string) (*Config, []string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, errReadConfig(path, err)
	}
	c := defaults()
	parseWarnings, err := decodeConfigYAML(data, c)
	if err != nil {
		return nil, nil, errParseYAML(path, err)
	}
	warnings := append([]string(nil), parseWarnings...)
	warnings = append(warnings, migrate(c)...)
	applyDefaults(c)
	warnings = append(warnings, normalizeOnboardingEmptyRouting(c)...)
	vwarns, err := c.validate()
	warnings = append(warnings, vwarns...)
	if err != nil {
		return nil, warnings, err
	}
	return c, warnings, nil
}

func decodeConfigYAML(data []byte, c *Config) ([]string, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	if hasSingBoxMode(&root) {
		return nil, fmt.Errorf("singbox.mode is no longer supported; use singbox.config_mode: auto|manual")
	}
	warnings, err := normalizeDNSServerKeys(&root)
	if err != nil {
		return nil, err
	}
	// B121: after normalization (it rewrites the legal `via:<x>` key shapes),
	// before Decode (which silently drops whatever it does not recognize).
	if err := checkUnknownKeys(&root); err != nil {
		return warnings, err
	}
	return warnings, root.Decode(c)
}

func normalizeDNSServerKeys(root *yaml.Node) ([]string, error) {
	doc := yamlDocumentMapping(root)
	if doc == nil {
		return nil, nil
	}
	dns := mappingValue(doc, "dns")
	if dns == nil || dns.Kind != yaml.MappingNode {
		return nil, nil
	}
	servers := mappingValue(dns, "servers")
	if servers == nil || servers.Kind != yaml.SequenceNode {
		return nil, nil
	}
	var warnings []string
	for i, server := range servers.Content {
		if server == nil || server.Kind != yaml.MappingNode {
			continue
		}
		viaKey := ""
		malformedViaKey := ""
		malformedViaIndex := -1
		malformedViaValue := ""
		for j := 0; j+1 < len(server.Content); j += 2 {
			key := server.Content[j]
			if key == nil {
				continue
			}
			name := strings.TrimSpace(key.Value)
			switch {
			case name == "detour":
				return nil, fmt.Errorf("dns.servers[%d].detour is no longer supported; use dns.servers[].via", i)
			case name == "via":
				viaKey = name
			case strings.HasPrefix(name, "via:"):
				if malformedViaKey != "" {
					return nil, fmt.Errorf("dns.servers[%d] has multiple malformed via keys %q and %q; keep only \"via: <client>\"", i, malformedViaKey, name)
				}
				value := strings.TrimSpace(strings.TrimPrefix(name, "via:"))
				if value == "" {
					value = "<client>"
				}
				malformedViaKey = name
				malformedViaIndex = j
				malformedViaValue = value
			}
		}
		if malformedViaKey == "" {
			continue
		}
		if viaKey != "" {
			return nil, fmt.Errorf("dns.servers[%d] has both %q and malformed %q; keep only \"via: %s\"", i, viaKey, malformedViaKey, malformedViaValue)
		}
		key := server.Content[malformedViaIndex]
		value := server.Content[malformedViaIndex+1]
		key.Value = "via"
		key.Tag = "!!str"
		value.Kind = yaml.ScalarNode
		value.Tag = "!!str"
		value.Value = malformedViaValue
		value.Style = 0
		warnings = append(warnings,
			fmt.Sprintf("config: dns.servers[%d].%s parsed as \"via: %s\"; add a space after ':'", i, malformedViaKey, malformedViaValue))
	}
	return warnings, nil
}

func yamlDocumentMapping(root *yaml.Node) *yaml.Node {
	if root == nil || root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return nil
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return nil
	}
	return doc
}

func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		k := mapping.Content[i]
		if k != nil && k.Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func hasSingBoxMode(root *yaml.Node) bool {
	if root == nil || root.Kind != yaml.DocumentNode || len(root.Content) == 0 {
		return false
	}
	doc := root.Content[0]
	if doc.Kind != yaml.MappingNode {
		return false
	}
	for i := 0; i+1 < len(doc.Content); i += 2 {
		if doc.Content[i].Value != "singbox" {
			continue
		}
		sb := doc.Content[i+1]
		if sb.Kind != yaml.MappingNode {
			return false
		}
		for j := 0; j+1 < len(sb.Content); j += 2 {
			if sb.Content[j].Value == "mode" {
				return true
			}
		}
	}
	return false
}

func defaults() *Config {
	return &Config{
		Supervisor: Supervisor{
			ShutdownTimeout: 15 * time.Second,
			MaxRestarts:     3,
			RestartWindow:   5 * time.Minute,
		},
		Logging: Logging{
			File:       "./watchdog.log",
			MaxSizeMB:  5,
			MaxBackups: 5,
		},
		EgressBridge: EgressBridge{
			Enabled:     false,
			Listen:      "127.0.0.1:18080",
			Upstream:    "127.0.0.1:18082",
			HoldTimeout: 3 * time.Second,
		},
	}
}

// bundledSingBoxCandidatesFn is the test seam for bundledSingBoxCandidates.
// Production path: nil (candidates computed from os.Executable + os.Getwd).
// Tests swap this to probe a temp dir without needing to chdir.
var bundledSingBoxCandidatesFn func() []string

// bundledSingBoxCandidates lists the paths where we look for a bundled
// sing-box binary when singbox.path is left empty. Order = preference:
//  1. ./sing-box/sing-box.exe relative to watchdog's own executable (release
//     layout: user unzips and runs — binary and sing-box/ sit side by side);
//  2. ./sing-box/sing-box.exe in the process cwd (dev workflow: go run from
//     the repo root).
func bundledSingBoxCandidates() []string {
	if bundledSingBoxCandidatesFn != nil {
		return bundledSingBoxCandidatesFn()
	}
	var paths []string
	if exe, err := os.Executable(); err == nil {
		paths = append(paths, filepath.Join(filepath.Dir(exe), "sing-box", "sing-box.exe"))
	}
	if cwd, err := os.Getwd(); err == nil {
		p := filepath.Join(cwd, "sing-box", "sing-box.exe")
		if !alreadyListed(paths, p) {
			paths = append(paths, p)
		}
	}
	return paths
}

// ResolveBundledSingBox returns the path to a bundled sing-box binary if one
// exists in any of the candidate locations, or "" otherwise. Doctor uses this
// to classify D1 as INFO (bundled) vs ERROR (missing).
func ResolveBundledSingBox() string {
	for _, p := range bundledSingBoxCandidates() {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	return ""
}

// SetBundledCandidatesForTest swaps the bundled-path candidate producer for
// test purposes (e.g. doctor tests that want to assert bundled-aware
// messaging without poking the filesystem). Returns a restore-function to
// defer. Not intended for production code.
func SetBundledCandidatesForTest(fn func() []string) func() {
	prev := bundledSingBoxCandidatesFn
	bundledSingBoxCandidatesFn = fn
	return func() { bundledSingBoxCandidatesFn = prev }
}

// IsBundledSingBoxPath reports whether p (after Clean + case-folding on
// Windows) matches any of the known bundled candidate paths. The file does
// NOT have to exist for this to return true — the check is purely
// path-shape. Used by doctor to phrase the "missing binary" error in
// bundled-aware terms.
func IsBundledSingBoxPath(p string) bool {
	if p == "" {
		return false
	}
	norm := normalizePath(p)
	for _, c := range bundledSingBoxCandidates() {
		if normalizePath(c) == norm {
			return true
		}
	}
	return false
}

func normalizePath(p string) string {
	p = filepath.Clean(p)
	// Windows is case-insensitive; other platforms aren't. We target Windows
	// but vet/IDE runs touch this on non-Windows — keep EqualFold semantics
	// by lowercasing unconditionally (the worst-case cost is a false-positive
	// on a case-sensitive FS where two different files happen to differ only
	// by case; vanishingly rare and only affects doctor messaging).
	return strings.ToLower(p)
}

func alreadyListed(paths []string, p string) bool {
	norm := normalizePath(p)
	for _, existing := range paths {
		if normalizePath(existing) == norm {
			return true
		}
	}
	return false
}

// DefaultSingBoxPath returns the expected bundled sing-box path for the
// current executable layout. The file may not exist yet (user runs
// scripts/fetch-singbox.ps1 after install); doctor reports that as ERROR.
func DefaultSingBoxPath() string {
	if candidates := bundledSingBoxCandidates(); len(candidates) > 0 {
		return candidates[0]
	}
	return "./sing-box/sing-box.exe"
}

func applyDefaults(c *Config) {
	d := defaults()
	if c.SchemaVersion == 0 {
		c.SchemaVersion = CurrentSchemaVersion
	}
	if c.SingBox.Path == "" {
		if p := ResolveBundledSingBox(); p != "" {
			c.SingBox.Path = p
		} else {
			// Binary not present yet — fill in the expected install location so
			// the field is non-empty. Doctor will report the missing file as
			// ERROR; validate() only checks structural completeness.
			c.SingBox.Path = DefaultSingBoxPath()
		}
	}
	if c.Supervisor.ShutdownTimeout == 0 {
		c.Supervisor.ShutdownTimeout = d.Supervisor.ShutdownTimeout
	}
	if c.Supervisor.MaxRestarts == 0 {
		c.Supervisor.MaxRestarts = d.Supervisor.MaxRestarts
	}
	if c.Supervisor.RestartWindow == 0 {
		c.Supervisor.RestartWindow = d.Supervisor.RestartWindow
	}
	if c.Supervisor.FrozenRetryMax == 0 {
		c.Supervisor.FrozenRetryMax = DefaultFrozenRetryMax
	}
	if strings.TrimSpace(c.Supervisor.RouteArbitration) == "" {
		c.Supervisor.RouteArbitration = RouteArbitrationPassive
	}
	if strings.TrimSpace(c.Supervisor.AdapterWatchMode) == "" {
		c.Supervisor.AdapterWatchMode = AdapterWatchModeAuto
	}
	if strings.TrimSpace(c.Supervisor.OfflineGate) == "" {
		c.Supervisor.OfflineGate = OfflineGateLink
	}
	if strings.TrimSpace(c.Supervisor.TunnelRecovery) == "" {
		c.Supervisor.TunnelRecovery = TunnelRecoveryReconnect
	}
	if c.Supervisor.TunnelCheckInterval == 0 {
		c.Supervisor.TunnelCheckInterval = DefaultTunnelCheckInterval
	}
	if c.Logging.File == "" {
		c.Logging.File = d.Logging.File
	}
	// B70: if the user-supplied (or defaulted) log path is relative, resolve
	// it against the cwd at Load time so the runtime path is stable for the
	// rest of the watchdog's lifetime. We stash the original raw value in
	// Logging.RawFile FIRST so doctor can warn on originally-relative paths
	// — without that, the absolutized File would always look absolute and
	// checkLoggingFileAbsolute would be dead code (B70 follow-up fix).
	c.Logging.RawFile = c.Logging.File
	if c.Logging.File != "" && !filepath.IsAbs(c.Logging.File) {
		if abs, err := filepath.Abs(c.Logging.File); err == nil {
			c.Logging.File = abs
		}
	}
	if c.Logging.MaxSizeMB == 0 {
		c.Logging.MaxSizeMB = d.Logging.MaxSizeMB
	}
	// Unset (0) -> default retention. A negative value is an explicit opt-in to
	// "delete rotated logs" (logger.New clamps <0 to 0, which is its delete-all
	// path) — that's how minimal-disk users keep the old behaviour without
	// colliding with "unset".
	if c.Logging.MaxBackups == 0 {
		c.Logging.MaxBackups = d.Logging.MaxBackups
	}
	if c.Probes.Enabled {
		if c.Probes.Level == "" {
			c.Probes.Level = ProbeLevelBasic
		}
		if c.Probes.Interval == 0 {
			c.Probes.Interval = 30 * time.Second
		}
		if c.Probes.Timeout == 0 {
			c.Probes.Timeout = 3 * time.Second
		}
		if !c.Probes.Access.PublicInternet && c.Probes.Access.Corporate.IsZero() {
			c.Probes.Access.PublicInternet = true
		}
	}
	if c.Security.EgressAudit.Enabled {
		if c.Security.EgressAudit.Mode == "" {
			c.Security.EgressAudit.Mode = EgressAuditModeLearn
		}
		if c.Security.EgressAudit.Interval == 0 {
			c.Security.EgressAudit.Interval = 30 * time.Second
		}
		if c.Security.EgressAudit.Timeout == 0 {
			c.Security.EgressAudit.Timeout = 3 * time.Second
		}
	}
	if c.Egress.Enabled {
		if c.Egress.Interval == 0 {
			c.Egress.Interval = 5 * time.Minute
		}
		if c.Egress.Timeout == 0 {
			c.Egress.Timeout = 5 * time.Second
		}
	}
	if c.Egress.Direct.Enabled {
		if c.Egress.Direct.Host == "" {
			c.Egress.Direct.Host = "www.gstatic.com:443"
		}
		if c.Egress.Direct.Timeout == 0 {
			// Tighter than egress.DefaultDirectTimeout on purpose: the canary
			// answers a liveness question, and a 5s stage budget delays the
			// verdict past the point where it is useful. See EgressDirect.
			c.Egress.Direct.Timeout = 2 * time.Second
		}
		if c.Egress.Direct.Interval == 0 {
			c.Egress.Direct.Interval = c.Egress.Interval
			if c.Egress.Direct.Interval == 0 {
				c.Egress.Direct.Interval = 5 * time.Minute
			}
		}
	}
	// Mode-specific defaults.
	if c.SingBox.Cleanup == "" {
		c.SingBox.Cleanup = CleanupAuto
	}
	if c.SingBox.LogLevel == "" {
		c.SingBox.LogLevel = SingBoxLogInfo
	}
	if c.SingBox.PacketLogPolicy == "" {
		c.SingBox.PacketLogPolicy = PacketLogDrop
	}
	if c.SingBox.DNSLogPolicy == "" {
		c.SingBox.DNSLogPolicy = DNSLogDrop
	}
	if c.SingBox.ConfigMode == SingBoxConfigModeAuto {
		if c.SingBox.EffectivePath == "" {
			c.SingBox.EffectivePath = DefaultEffectivePath
		}
		if c.SingBox.TUNInterface == "" {
			c.SingBox.TUNInterface = DefaultTUNInterface
		}
		if c.SingBox.TUNStrictRoute == nil {
			c.SingBox.TUNStrictRoute = BoolPtr(true)
		}
		if c.SingBox.ProfileSwitch == "" {
			c.SingBox.ProfileSwitch = ProfileSwitchRestart
		}
		c.Routing.OnClientDown = strings.ToLower(strings.TrimSpace(c.Routing.OnClientDown))
		if c.Routing.OnClientDown == "" {
			c.Routing.OnClientDown = OnClientDownPass
		}
	}
	if c.SingBox.ConfigMode == SingBoxConfigModeManual && c.SingBox.Config == "" {
		c.SingBox.Config = DefaultSingBoxConfigPath
	}
	if c.ClashAPI.Enabled == nil {
		c.ClashAPI.Enabled = BoolPtr(true)
	}
	if c.ClashAPI.IsEnabled() && strings.TrimSpace(c.ClashAPI.URL) == "" {
		c.ClashAPI.URL = DefaultClashAPIURL
	}
	if c.EgressBridge.Enabled {
		if strings.TrimSpace(c.EgressBridge.Listen) == "" {
			c.EgressBridge.Listen = d.EgressBridge.Listen
		}
		if strings.TrimSpace(c.EgressBridge.Upstream) == "" {
			c.EgressBridge.Upstream = d.EgressBridge.Upstream
		}
		if c.EgressBridge.HoldTimeout <= 0 {
			c.EgressBridge.HoldTimeout = d.EgressBridge.HoldTimeout
		}
		if c.EgressBridge.Standby.IsEnabled() {
			if c.EgressBridge.Standby.ProbeInterval <= 0 {
				c.EgressBridge.Standby.ProbeInterval = DefaultStandbyProbeInterval
			}
			if c.EgressBridge.Standby.HandbackAfter <= 0 {
				c.EgressBridge.Standby.HandbackAfter = DefaultStandbyHandbackAfter
			}
		}
	}
	normalizeDNSVia(c)
}

// Standby front defaults. The probe interval IS the takeover budget: it is
// how long the shared address stays dead after its owner dies, and it is
// deliberately far below the 5-9s a daemon supervisor needs to respawn that
// owner. HandbackAfter is measured in those same ticks.
const (
	DefaultStandbyProbeInterval = time.Second
	DefaultStandbyHandbackAfter = 3
)

// validateEgressBridge checks the bridge addresses. The standby front is the
// part that can be wired into a loop (serving an address it also dials), so
// its distinctness from upstream/fallback is enforced, not documented.
func (c *Config) validateEgressBridge() error {
	if !c.EgressBridge.Enabled {
		return nil
	}
	for field, addr := range map[string]string{
		"egress_bridge.listen":   c.EgressBridge.Listen,
		"egress_bridge.upstream": c.EgressBridge.Upstream,
	} {
		if _, _, err := net.SplitHostPort(strings.TrimSpace(addr)); err != nil {
			return fmt.Errorf("%s = %q must be host:port: %w", field, addr, err)
		}
	}
	if err := c.validateBridgeScope(); err != nil {
		return err
	}
	sb := c.EgressBridge.Standby
	if !sb.IsEnabled() {
		return nil
	}
	listen := strings.TrimSpace(sb.Listen)
	if _, _, err := net.SplitHostPort(listen); err != nil {
		return fmt.Errorf("egress_bridge.standby.listen = %q must be host:port: %w", sb.Listen, err)
	}
	// A front that proxies to itself is an infinite loop, and one that shadows
	// the primary front can never bind. Both are silent at runtime, so they are
	// rejected at load.
	for field, addr := range map[string]string{
		"egress_bridge.listen":   c.EgressBridge.Listen,
		"egress_bridge.upstream": c.EgressBridge.Upstream,
		"egress_bridge.fallback": c.EgressBridge.Fallback,
	} {
		if strings.TrimSpace(addr) != "" && strings.EqualFold(strings.TrimSpace(addr), listen) {
			return fmt.Errorf("egress_bridge.standby.listen = %q collides with %s — the standby front would proxy to itself or shadow the primary listener", sb.Listen, field)
		}
	}
	if beacon := strings.TrimSpace(sb.OwnerBeacon); beacon != "" {
		if _, _, err := net.SplitHostPort(beacon); err != nil {
			return fmt.Errorf("egress_bridge.standby.owner_beacon = %q must be host:port: %w", sb.OwnerBeacon, err)
		}
		if strings.EqualFold(beacon, listen) {
			return fmt.Errorf("egress_bridge.standby.owner_beacon = %q is the standby address itself — the beacon must be the owner's own port, the one only it can hold", sb.OwnerBeacon)
		}
	}
	return nil
}

// validateBridgeScope enforces the rule that keeps the bridge from becoming an
// open proxy: a listener that is not on loopback must name the peers allowed to
// use it. There is no authentication on a CONNECT front, so the CIDR scope is
// the whole access decision; shipping without it would mean any peer that can
// reach the port gets a free exit through the machine's VPN underlays.
//
// Loopback binds are left alone — that is today's shape (127.0.0.1:18080) and
// the OS already scopes it.
func (c *Config) validateBridgeScope() error {
	for i, cidr := range c.EgressBridge.AllowFrom {
		if strings.TrimSpace(cidr) == "" {
			return fmt.Errorf("egress_bridge.allow_from[%d] is empty", i)
		}
		if _, _, err := net.ParseCIDR(strings.TrimSpace(cidr)); err != nil {
			return fmt.Errorf("egress_bridge.allow_from[%d] = %q is not a CIDR (want e.g. 172.24.160.0/20): %w", i, cidr, err)
		}
	}
	for field, addr := range map[string]string{
		"egress_bridge.listen":         c.EgressBridge.Listen,
		"egress_bridge.standby.listen": c.EgressBridge.Standby.Listen,
	} {
		if strings.TrimSpace(addr) == "" || IsLoopbackListen(addr) {
			continue
		}
		// An address that is not host:port at all is a shape error, reported by
		// the caller's own checks. Claiming it is "not loopback" would answer a
		// typo with a security lecture.
		if _, _, err := net.SplitHostPort(strings.TrimSpace(addr)); err != nil {
			continue
		}
		if len(c.EgressBridge.AllowFrom) == 0 {
			return fmt.Errorf("%s = %q is not loopback: the bridge is an unauthenticated CONNECT proxy into this machine's underlays, so a reachable listener needs egress_bridge.allow_from (consumer CIDRs, e.g. the WSL subnet) before it may serve", field, addr)
		}
	}
	return nil
}

// IsLoopbackListen reports whether a host:port listen address binds only the
// loopback interface. An empty or wildcard host ("", "0.0.0.0", "::", "*")
// is NOT loopback: those bind every interface, which is the case the scope
// rule exists for. A hostname that is not an IP literal is treated as
// non-loopback except for "localhost" — resolution is a runtime property and
// guessing it at load would be the wrong way to be permissive.
func IsLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// DefaultClashAPIURL is the localhost-bound clash-api endpoint applied when
// the user has not set clash_api.url. Bind to 127.0.0.1 so the controller is
// not reachable from the network.
const DefaultClashAPIURL = "http://127.0.0.1:9090"

// DefaultSingBoxConfigPath is the default singbox.config value applied by
// applyDefaults when the user has config_mode: manual but has not set a config
// path. Doctor validates the path's existence; validate() only requires it
// to be non-empty.
const DefaultSingBoxConfigPath = "./singbox.config.json"

// migrate folds deprecated fields into their current location and auto-detects
// singbox.config_mode based on presence of singbox.config. Returns
// human-readable warnings describing each migration performed.
func migrate(c *Config) []string {
	var warnings []string

	// supervisor.tun_adapters → singbox.tun_adapters (legacy plural slot, then
	// folded singular below). Keep the historic warning string for back-compat.
	if len(c.Supervisor.TUNAdapters) > 0 {
		switch {
		case len(c.SingBox.TUNAdapters) == 0:
			c.SingBox.TUNAdapters = c.Supervisor.TUNAdapters
			warnings = append(warnings,
				"config: supervisor.tun_adapters is deprecated — moved to singbox.tun_adapters")
		default:
			warnings = append(warnings,
				"config: both supervisor.tun_adapters and singbox.tun_adapters set; ignoring supervisor.tun_adapters")
		}
		c.Supervisor.TUNAdapters = nil
	}

	// singbox.tun_adapters[] (deprecated plural) → singbox.tun_interface
	// (singular). First entry wins; rest are reported as ignored. Only fold
	// when tun_interface is empty (explicit singular always wins).
	if len(c.SingBox.TUNAdapters) > 0 {
		if c.SingBox.TUNInterface == "" {
			first := c.SingBox.TUNAdapters[0]
			c.SingBox.TUNInterface = first
			if len(c.SingBox.TUNAdapters) > 1 {
				warnings = append(warnings, fmt.Sprintf(
					"config: singbox.tun_adapters is deprecated; cleanup now targets a single sing-box TUN interface. Using first entry %q, ignoring the rest.",
					first))
			} else {
				warnings = append(warnings, fmt.Sprintf(
					"config: singbox.tun_adapters is deprecated; use singbox.tun_interface instead. Migrated %q.",
					first))
			}
		} else {
			warnings = append(warnings,
				"config: both singbox.tun_adapters and singbox.tun_interface set; ignoring singbox.tun_adapters")
		}
		c.SingBox.TUNAdapters = nil
	}

	// Auto-detect config mode from presence of singbox.config.
	if c.SingBox.ConfigMode == "" {
		if c.SingBox.Config != "" {
			c.SingBox.ConfigMode = SingBoxConfigModeManual
			warnings = append(warnings,
				"config: singbox.config_mode not set; auto-detected manual (singbox.config present)")
		} else {
			c.SingBox.ConfigMode = SingBoxConfigModeAuto
		}
	}

	// auto mode: singbox.config is the wrong slot — that's what
	// effective_path is for. If both are empty, just clear config; if config
	// is set and effective_path empty, fold it over with a WARN.
	if c.SingBox.ConfigMode == SingBoxConfigModeAuto && c.SingBox.Config != "" && c.SingBox.Overrides.IsZero() {
		if c.SingBox.EffectivePath == "" {
			c.SingBox.EffectivePath = c.SingBox.Config
			warnings = append(warnings,
				"config: in auto config mode, singbox.config is output path; use singbox.effective_path")
		} else {
			warnings = append(warnings,
				"config: auto config mode ignores singbox.config; using singbox.effective_path")
		}
		c.SingBox.Config = ""
	}

	// manual mode: tun_interface is ignored — JSON is the only source of truth.
	if c.SingBox.ConfigMode == SingBoxConfigModeManual && c.SingBox.TUNInterface != "" {
		warnings = append(warnings,
			"config: tun_interface is ignored in manual config mode; cleanup=auto derives the TUN name from inbounds[type=tun].interface_name in the sing-box JSON. Remove tun_interface from config.yaml or switch to config_mode: auto.")
		c.SingBox.TUNInterface = ""
	}
	if c.SingBox.ConfigMode == SingBoxConfigModeManual && c.SingBox.TUNStrictRoute != nil {
		warnings = append(warnings,
			"config: tun_strict_route is ignored in manual config mode; set strict_route in the user-owned sing-box JSON or switch to config_mode: auto.")
		c.SingBox.TUNStrictRoute = nil
	}
	if c.SingBox.ConfigMode == SingBoxConfigModeManual && c.SingBox.TUNRouteAddress != nil {
		warnings = append(warnings,
			"config: tun_route_address is ignored in manual config mode; set route_address in the user-owned sing-box JSON or switch to config_mode: auto.")
		c.SingBox.TUNRouteAddress = nil
	}
	if c.SingBox.ConfigMode == SingBoxConfigModeManual && c.SingBox.TUNStack != "" {
		warnings = append(warnings,
			"config: tun_stack is ignored in manual config mode; set stack in the user-owned sing-box JSON or switch to config_mode: auto.")
		c.SingBox.TUNStack = ""
	}
	if c.SingBox.ConfigMode == SingBoxConfigModeManual && c.SingBox.ProfileSwitch != "" {
		warnings = append(warnings,
			"config: profile_switch is ignored in manual config mode; the user-owned sing-box JSON is profile-agnostic, so profile switches never restart sing-box. Switch to config_mode: auto for hot profile switching.")
		c.SingBox.ProfileSwitch = ""
	}

	return warnings
}

func normalizeOnboardingEmptyRouting(c *Config) []string {
	if c == nil || c.SingBox.ConfigMode != SingBoxConfigModeAuto || !c.isOnboardingEmpty() {
		return nil
	}
	ref := strings.TrimSpace(c.Routing.Default)
	if !strings.HasPrefix(ref, "via:") {
		return nil
	}
	name := strings.TrimPrefix(ref, "via:")
	if name == "" {
		return nil
	}
	c.Routing.Default = "direct"
	return []string{fmt.Sprintf("config: routing.default %q references no clients in empty first-start config; using safe direct default until the user chooses a default outbound", ref)}
}

func (c *Config) isOnboardingEmpty() bool {
	return len(c.Clients) == 0 && len(c.Profiles) == 0 && strings.TrimSpace(c.DefaultProfile) == ""
}

// HotProfileSwitch reports whether hot profile switching is active: auto
// config mode with singbox.profile_switch: hot. In this mode sbgen emits the
// union of all profiles (see ProfileUnion) plus the pilot-egress selector, so
// every profile renders byte-identical JSON and CmdSwitchProfile flips the
// selector through the clash_api instead of restarting sing-box.
func (c *Config) HotProfileSwitch() bool {
	return c != nil &&
		c.SingBox.ConfigMode == SingBoxConfigModeAuto &&
		c.SingBox.ProfileSwitch == ProfileSwitchHot
}

// FailClosedOnClientDown reports whether routes into a client whose routing
// surface is down must reject instead of dialling it (routing.on_client_down:
// block, auto config mode only). In this mode sbgen wraps every client in a
// `pilot-via-<client>` selector over [<client>, block] and the supervisor
// flips that selector from the client's watched Up/Down state.
func (c *Config) FailClosedOnClientDown() bool {
	return c != nil &&
		c.SingBox.ConfigMode == SingBoxConfigModeAuto &&
		c.Routing.OnClientDown == OnClientDownBlock
}

// ProfileUnion returns the deduplicated union of every profile's client list.
// Order is deterministic — profiles by sorted name, members in declared
// order — so generated artifacts stay byte-stable across runs (hot profile
// switching relies on byte-identical renders).
func (c *Config) ProfileUnion() []string {
	names := make([]string, 0, len(c.Profiles))
	for name := range c.Profiles {
		names = append(names, name)
	}
	sort.Strings(names)
	seen := make(map[string]bool)
	var out []string
	for _, p := range names {
		for _, m := range c.Profiles[p] {
			if seen[m] {
				continue
			}
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

func (c *Config) validate() ([]string, error) {
	if c.SingBox.Path == "" {
		return nil, errSingboxPathRequired()
	}
	// Binary existence is a runtime concern: doctor reports it as ERROR so the
	// TUI can guide the user. validate() only checks structural completeness.

	switch c.SingBox.ConfigMode {
	case SingBoxConfigModeAuto, SingBoxConfigModeManual:
	default:
		return nil, errSingboxConfigModeInvalid(string(c.SingBox.ConfigMode))
	}
	switch c.SingBox.Cleanup {
	case CleanupAuto, CleanupOff:
	default:
		return nil, fmt.Errorf("singbox.cleanup = %q (want auto | off)", c.SingBox.Cleanup)
	}
	switch c.SingBox.LogLevel {
	case SingBoxLogDebug, SingBoxLogInfo, SingBoxLogWarn, SingBoxLogError:
	default:
		return nil, fmt.Errorf("singbox.log_level = %q (want debug | info | warn | error)", c.SingBox.LogLevel)
	}
	switch c.SingBox.PacketLogPolicy {
	case PacketLogAggregate, PacketLogDrop, PacketLogPass:
	default:
		return nil, fmt.Errorf("singbox.packet_log_policy = %q (want aggregate | drop | pass)", c.SingBox.PacketLogPolicy)
	}
	switch c.SingBox.DNSLogPolicy {
	case DNSLogAggregate, DNSLogDrop, DNSLogPass:
	default:
		return nil, fmt.Errorf("singbox.dns_log_policy = %q (want aggregate | drop | pass)", c.SingBox.DNSLogPolicy)
	}
	switch c.SingBox.TUNStack {
	case "", TUNStackSystem, TUNStackGvisor, TUNStackMixed:
	default:
		return nil, fmt.Errorf("singbox.tun_stack = %q (want system | gvisor | mixed)", c.SingBox.TUNStack)
	}
	switch c.Supervisor.RouteArbitration {
	case RouteArbitrationPassive, RouteArbitrationActive, RouteArbitrationDisabled:
	default:
		return nil, fmt.Errorf("supervisor.route_arbitration = %q (want active | passive | disabled)", c.Supervisor.RouteArbitration)
	}
	switch c.Supervisor.AdapterWatchMode {
	case AdapterWatchModeAuto, AdapterWatchModeEvent, AdapterWatchModePoll:
	default:
		return nil, fmt.Errorf("supervisor.adapter_watch_mode = %q (want auto | event | poll)", c.Supervisor.AdapterWatchMode)
	}
	if v := c.Supervisor.FrozenRetryMax; v > 0 && v < minFrozenRetryMax {
		return nil, fmt.Errorf("supervisor.frozen_retry_max = %s (want at least %s, or a negative value to keep a frozen client frozen until a manual restart)", v, minFrozenRetryMax)
	}
	switch c.Supervisor.OfflineGate {
	case OfflineGateOff, OfflineGateObserve, OfflineGateLink, OfflineGateFull:
	default:
		return nil, fmt.Errorf("supervisor.offline_gate = %q (want off | observe | link | full)", c.Supervisor.OfflineGate)
	}
	switch c.Supervisor.TunnelRecovery {
	case TunnelRecoveryReconnect, TunnelRecoveryAlert:
	default:
		return nil, fmt.Errorf("supervisor.tunnel_recovery = %q (want reconnect | alert)", c.Supervisor.TunnelRecovery)
	}
	if v := c.Supervisor.TunnelCheckInterval; v > 0 && v < minTunnelCheckInterval {
		return nil, fmt.Errorf("supervisor.tunnel_check_interval = %s (want at least %s, or a negative value for event triggers only)", v, minTunnelCheckInterval)
	}

	switch c.SingBox.ConfigMode {
	case SingBoxConfigModeAuto:
		if c.SingBox.EffectivePath == "" {
			return nil, errSingboxEffectivePathRequired()
		}
		if c.SingBox.TUNInterface == "" {
			return nil, errSingboxTUNRequired()
		}
		if err := validateCIDRList("singbox.tun_route_address", c.SingBox.TUNRouteAddress); err != nil {
			return nil, err
		}
		// B71: same CIDR validation pattern for the exclude list. Sibling field
		// (tun_route_address) is already validated above; mismatched validation
		// for the exclude list lets garbage like "10.0.0.0/33" or non-CIDR
		// strings reach the sing-box generator and break startup with a
		// confusing parser error far from the config field that's wrong.
		if err := validateExcludeCIDRList("singbox.tun_route_exclude_address", c.SingBox.TUNRouteExcludeAddress); err != nil {
			return nil, err
		}
		if err := validateHostOrCIDRList("singbox.admin_bypass_hosts", c.SingBox.AdminBypassHosts); err != nil {
			return nil, err
		}
		switch c.SingBox.ProfileSwitch {
		case ProfileSwitchRestart, ProfileSwitchHot:
		default:
			return nil, fmt.Errorf("singbox.profile_switch = %q (want restart | hot)", c.SingBox.ProfileSwitch)
		}
		if c.SingBox.ProfileSwitch == ProfileSwitchHot && !c.ClashAPI.IsEnabled() {
			return nil, fmt.Errorf("singbox.profile_switch = hot requires clash_api.enabled = true (the supervisor flips the pilot-egress selector through the clash_api)")
		}
		switch c.Routing.OnClientDown {
		case OnClientDownPass, OnClientDownBlock:
		default:
			return nil, fmt.Errorf("routing.on_client_down = %q (want pass | block)", c.Routing.OnClientDown)
		}
		if c.Routing.OnClientDown == OnClientDownBlock && !c.ClashAPI.IsEnabled() {
			return nil, fmt.Errorf("routing.on_client_down = block requires clash_api.enabled = true (the supervisor flips the per-client pilot-via-<client> selectors through the clash_api)")
		}
	case SingBoxConfigModeManual:
		if c.SingBox.Config == "" {
			return nil, errSingboxManualConfigRequired()
		}
		if _, err := os.Stat(c.SingBox.Config); err != nil {
			return nil, fmt.Errorf("singbox.config not accessible: %w", err)
		}
		if !c.Routing.IsZero() || !c.DNS.IsZero() || !c.SingBox.Overrides.IsZero() || c.DNS.ForceSystemResolver {
			return nil, fmt.Errorf("routing/dns/overrides require auto config mode (singbox.config_mode = auto)")
		}
	}
	if err := c.validateProbes(); err != nil {
		return nil, err
	}
	if err := c.validateClashAPI(); err != nil {
		return nil, err
	}
	if err := c.validateEgressBridge(); err != nil {
		return nil, err
	}
	if err := c.validateOverrideTags(); err != nil {
		return nil, err
	}

	cw, err := c.validateClientsAndProfiles()
	if w := c.clashAPIBindWarning(); w != "" {
		cw = append(cw, w)
	}
	if err != nil {
		return cw, err
	}
	if err := c.validateSecurity(); err != nil {
		return cw, err
	}
	rw, err := c.validateRoutingAndDNS()
	if err != nil {
		return append(cw, rw...), err
	}
	if err := c.validateNRPT(); err != nil {
		return append(cw, rw...), err
	}
	if err := c.validateHostFallback(); err != nil {
		return append(cw, rw...), err
	}
	aw, err := c.validateAccessGroups()
	if err != nil {
		return append(append(cw, rw...), aw...), err
	}
	return append(append(cw, rw...), aw...), nil
}

// validateClashAPI checks structural validity of clash_api: URL parses to a
// usable host:port. We do not require URL when Enabled is explicitly false.
func (c *Config) validateClashAPI() error {
	if !c.ClashAPI.IsEnabled() {
		return nil
	}
	raw := strings.TrimSpace(c.ClashAPI.URL)
	if raw == "" {
		return fmt.Errorf("clash_api.url is empty (enabled=true)")
	}
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil {
			return fmt.Errorf("clash_api.url = %q is not a valid URL: %w", raw, err)
		}
		if u.Host == "" {
			return fmt.Errorf("clash_api.url = %q has no host", raw)
		}
		return nil
	}
	if _, _, err := net.SplitHostPort(raw); err != nil {
		return fmt.Errorf("clash_api.url = %q must be a URL or host:port: %w", raw, err)
	}
	return nil
}

// clashAPIBindWarning returns a non-empty warning when the clash-api
// controller binds a non-loopback wildcard address without a secret (B69a):
// any LAN client could then inspect connections and flip modes through the
// Clash API.
func (c *Config) clashAPIBindWarning() string {
	if !c.ClashAPI.IsEnabled() || strings.TrimSpace(c.ClashAPI.Secret) != "" {
		return ""
	}
	hostport := c.ClashAPI.HostPort()
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "0.0.0.0", "::", "[::]", "*", "":
		return fmt.Sprintf(
			"config: clash_api listens on %q without a secret — any LAN client can inspect connections and switch modes; set clash_api.secret or bind to 127.0.0.1",
			hostport)
	}
	return ""
}

func validateCIDRList(field string, values []string) error {
	for i, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			return fmt.Errorf("%s[%d] is empty", field, i)
		}
		if _, _, err := net.ParseCIDR(v); err != nil {
			return fmt.Errorf("%s[%d] = %q is not a CIDR: %w", field, i, raw, err)
		}
	}
	return nil
}

// validateExcludeCIDRList mirrors validateCIDRList but uses the B71 error
// shape ("%s[%d] = %q: not a valid CIDR"). Separate helper keeps the
// existing tun_route_address error message stable for any test/UI that
// already pins it.
func validateExcludeCIDRList(field string, values []string) error {
	for i, raw := range values {
		v := strings.TrimSpace(raw)
		if v == "" {
			return fmt.Errorf("%s[%d] is empty", field, i)
		}
		if _, _, err := net.ParseCIDR(v); err != nil {
			return fmt.Errorf("%s[%d] = %q: not a valid CIDR", field, i, raw)
		}
	}
	return nil
}

// normalizeHostToCIDR turns a bare IP into a host CIDR (/32 for IPv4, /128 for
// IPv6) and leaves an already-valid CIDR unchanged. ok=false when unparseable.
func normalizeHostToCIDR(raw string) (cidr string, ok bool) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return "", false
	}
	if _, _, err := net.ParseCIDR(v); err == nil {
		return v, true
	}
	ip := net.ParseIP(v)
	if ip == nil {
		return "", false
	}
	if ip.To4() != nil {
		return v + "/32", true
	}
	return v + "/128", true
}

// validateHostOrCIDRList accepts bare IPs and CIDRs (admin_bypass_hosts is
// human-edited; a bare server IP is the common case).
func validateHostOrCIDRList(field string, values []string) error {
	for i, raw := range values {
		if strings.TrimSpace(raw) == "" {
			return fmt.Errorf("%s[%d] is empty", field, i)
		}
		if _, ok := normalizeHostToCIDR(raw); !ok {
			return fmt.Errorf("%s[%d] = %q: not a valid IP or CIDR", field, i, raw)
		}
	}
	return nil
}

// AdminBypassCIDRs returns AdminBypassHosts normalized to CIDR form for the
// sing-box generator. Unparseable entries are dropped (validate() already
// rejected them on load; this stays defensive).
func (s SingBox) AdminBypassCIDRs() []string {
	out := make([]string, 0, len(s.AdminBypassHosts))
	for _, h := range s.AdminBypassHosts {
		if cidr, ok := normalizeHostToCIDR(h); ok {
			out = append(out, cidr)
		}
	}
	return out
}

func (c *Config) validateProbes() error {
	if !c.Probes.Enabled && c.Probes.IsZero() {
		return nil
	}
	switch c.Probes.Level {
	case "", ProbeLevelBasic, ProbeLevelFull:
	default:
		return fmt.Errorf("probes.level = %q (want basic | full)", c.Probes.Level)
	}
	if c.Probes.Interval < 0 {
		return fmt.Errorf("probes.interval must be >= 0")
	}
	if c.Probes.Timeout < 0 {
		return fmt.Errorf("probes.timeout must be >= 0")
	}
	for i, url := range c.Probes.Access.Corporate.URLs {
		if strings.TrimSpace(url) == "" {
			return fmt.Errorf("probes.access.corporate.urls[%d] is empty", i)
		}
	}
	for i, domain := range c.Probes.Access.Corporate.Domains {
		if strings.TrimSpace(domain) == "" {
			return fmt.Errorf("probes.access.corporate.domains[%d] is empty", i)
		}
	}
	for i, ip := range c.Probes.Access.Corporate.IPs {
		if strings.TrimSpace(ip) == "" {
			return fmt.Errorf("probes.access.corporate.ips[%d] is empty", i)
		}
	}
	return nil
}

func (c *Config) validateSecurity() error {
	a := c.Security.EgressAudit
	if !a.Enabled && a.IsZero() {
		return nil
	}
	switch a.Mode {
	case "", EgressAuditModeLearn:
	default:
		return fmt.Errorf("security.egress_audit.mode = %q (want learn)", a.Mode)
	}
	if a.Interval < 0 {
		return fmt.Errorf("security.egress_audit.interval must be >= 0")
	}
	if a.Timeout < 0 {
		return fmt.Errorf("security.egress_audit.timeout must be >= 0")
	}
	for name, policy := range a.Clients {
		if _, ok := c.Clients[name]; !ok {
			return fmt.Errorf("security.egress_audit.clients.%s references unknown client", name)
		}
		for i, ep := range policy.Allow {
			if strings.TrimSpace(ep.Address) == "" {
				return fmt.Errorf("security.egress_audit.clients.%s.allow[%d].address is empty", name, i)
			}
			if ep.Port <= 0 || ep.Port > 65535 {
				return fmt.Errorf("security.egress_audit.clients.%s.allow[%d].port must be 1..65535", name, i)
			}
		}
	}
	return nil
}

// ValidateClientsAndProfiles is the exported entry point for the clients /
// profiles / default_profile section of validation, without the singbox.path
// os.Stat that c.validate() does. Used by the wizard preset shape-tests and
// by the review step to validate an in-memory Config before Save.
func (c *Config) ValidateClientsAndProfiles() ([]string, error) {
	return c.validateClientsAndProfiles()
}

func (c *Config) validateClientsAndProfiles() ([]string, error) {
	var warnings []string
	// Old-style config: no clients, no profiles — nothing to validate.
	if len(c.Clients) == 0 && len(c.Profiles) == 0 && c.DefaultProfile == "" {
		return nil, nil
	}

	// If profiles are declared, clients must be too (references would all dangle otherwise).
	if len(c.Clients) == 0 {
		return nil, fmt.Errorf("profiles declared without any clients")
	}

	for name, spec := range c.Clients {
		w, err := validateClient(name, spec)
		if err != nil {
			return nil, err
		}
		warnings = append(warnings, w...)
		spec.deprecatedModeUsed = false
		c.Clients[name] = spec
	}

	if len(c.Profiles) == 0 {
		return nil, fmt.Errorf("clients declared without any profiles")
	}
	for pname, members := range c.Profiles {
		if len(members) == 0 {
			return nil, fmt.Errorf("profile %q is empty", pname)
		}
		for _, m := range members {
			if _, ok := c.Clients[m]; !ok {
				return nil, fmt.Errorf("profile %q references unknown client %q", pname, m)
			}
		}
	}

	if c.DefaultProfile == "" {
		return nil, fmt.Errorf("default_profile is required when profiles are declared")
	}
	if _, ok := c.Profiles[c.DefaultProfile]; !ok {
		return nil, fmt.Errorf("default_profile %q does not exist in profiles", c.DefaultProfile)
	}
	return warnings, nil
}

// validateRoutingAndDNS checks routing.default / rules[].outbound shapes and
// references, and dns.rules[].server → dns.servers[].tag references. Only
// runs in auto config mode; manual config mode is gated upstream.
func (c *Config) validateRoutingAndDNS() ([]string, error) {
	if c.SingBox.ConfigMode != SingBoxConfigModeAuto {
		return nil, nil
	}
	var warnings []string
	if c.Routing.Default != "" {
		if err := c.checkOutboundRef("routing.default", c.Routing.Default); err != nil {
			return warnings, err
		}
		// Default egress must stay a client/direct/block: the hot
		// profile-switch selector (sbgen.buildEgressSelector) carries client
		// outbounds only, so a tag: default would render an egress the
		// selector can never assert.
		if strings.HasPrefix(c.Routing.Default, "tag:") {
			return warnings, fmt.Errorf("routing.default = %q: tag:<extra-outbound> is only allowed in routing.rules[].outbound / dns.servers[].via / non-default access groups; default egress wants direct | block | via:<client>", c.Routing.Default)
		}
	}
	for i, r := range c.Routing.Rules {
		if r.Outbound == "" {
			return warnings, fmt.Errorf("routing.rules[%d].outbound is required", i)
		}
		if err := c.checkOutboundRef(fmt.Sprintf("routing.rules[%d].outbound", i), r.Outbound); err != nil {
			return warnings, err
		}
		if err := validateRouteMatch(i, r.Match); err != nil {
			return warnings, err
		}
		if r.Killswitch {
			w, err := c.validateKillswitchRule(i, r)
			warnings = append(warnings, w...)
			if err != nil {
				return warnings, err
			}
		}
	}
	tags := make(map[string]bool, len(c.DNS.Servers))
	for i, s := range c.DNS.Servers {
		if s.Tag == "" {
			return warnings, fmt.Errorf("dns.servers[%d].tag is required", i)
		}
		if tags[s.Tag] {
			return warnings, fmt.Errorf("dns.servers[%d].tag %q is duplicated", i, s.Tag)
		}
		tags[s.Tag] = true
		if s.Detour != "" {
			if err := c.checkOutboundRef(fmt.Sprintf("dns.servers[%d].via", i), s.Detour); err != nil {
				return warnings, err
			}
		}
	}
	for i, r := range c.DNS.Rules {
		if r.Server == "" {
			return warnings, fmt.Errorf("dns.rules[%d].server is required", i)
		}
		if !tags[r.Server] {
			return warnings, fmt.Errorf("dns.rules[%d].server %q does not match any dns.servers[].tag", i, r.Server)
		}
	}
	w, err := c.validateClientFallbacks(tags)
	warnings = append(warnings, w...)
	return warnings, err
}

// validateClientFallbacks checks clients.<name>.on_down, the per-client
// fail-closed fallback. Every reference must resolve, the fallback must be a
// policy exit (never `direct`, never the client itself), and it only means
// something under routing.on_client_down: block — a fallback the guard can
// never flip to would be a config that lies about what happens in an outage.
func (c *Config) validateClientFallbacks(dnsTags map[string]bool) ([]string, error) {
	var warnings []string
	names := make([]string, 0, len(c.Clients))
	for name := range c.Clients {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		od := c.Clients[name].OnDown
		if od.IsZero() {
			continue
		}
		field := fmt.Sprintf("clients.%s.on_down", name)
		if c.Routing.OnClientDown != OnClientDownBlock {
			return warnings, fmt.Errorf("%s requires routing.on_client_down: block (the fallback is what the fail-closed guard flips to instead of block)", field)
		}
		if od.Outbound == "" {
			return warnings, fmt.Errorf("%s.outbound is required when on_down is set", field)
		}
		switch od.Outbound {
		case "direct":
			return warnings, fmt.Errorf("%s.outbound = direct is not allowed: a fallback is another policy exit, never the raw ISP link (traffic you routed through a VPN would leave with your real IP)", field)
		case "block":
			return warnings, fmt.Errorf("%s.outbound = block is what happens without on_down; drop the key or name a fallback exit", field)
		}
		if err := c.checkOutboundRef(field+".outbound", od.Outbound); err != nil {
			return warnings, err
		}
		if od.Outbound == "via:"+name {
			return warnings, fmt.Errorf("%s.outbound = %q points the client at itself", field, od.Outbound)
		}
		if err := c.checkFallbackChain(field+".outbound", od.Outbound, false); err != nil {
			return warnings, err
		}
		bound := c.dnsServersVia(name)
		if od.DNS == "" {
			if len(bound) > 0 {
				warnings = append(warnings, fmt.Sprintf("config: %s.dns is unset while dns.servers %v are reached via %s — names split-resolved through them keep failing while %s is down (set on_down.dns to a server the fallback exit can reach)", field, bound, name, name))
			}
			continue
		}
		if !dnsTags[od.DNS] {
			return warnings, fmt.Errorf("%s.dns %q does not match any dns.servers[].tag", field, od.DNS)
		}
		for _, tag := range bound {
			if tag == od.DNS {
				return warnings, fmt.Errorf("%s.dns %q is itself reached via %s — as dead as the client during its outage", field, od.DNS, name)
			}
		}
	}
	return warnings, nil
}

// validateNRPT checks the client gate on nrpt.rules: the gated servers must
// be a strict subset of name_servers (something has to stay in the rule),
// the client must exist, and the gate rides the fail-closed verdict, so it
// only means something under routing.on_client_down: block.
func (c *Config) validateNRPT() error {
	for i, r := range c.NRPT.Rules {
		field := fmt.Sprintf("nrpt.rules[%d]", i)
		if r.Client == "" {
			if len(r.ClientNameServers) > 0 {
				return fmt.Errorf("%s.client_name_servers needs %s.client (the client whose outage removes them)", field, field)
			}
			continue
		}
		if _, ok := c.Clients[r.Client]; !ok {
			return fmt.Errorf("%s.client %q is not a declared client", field, r.Client)
		}
		if c.Routing.OnClientDown != OnClientDownBlock {
			return fmt.Errorf("%s.client requires routing.on_client_down: block (the gate follows the fail-closed verdict)", field)
		}
		if len(r.ClientNameServers) == 0 {
			return fmt.Errorf("%s.client_name_servers is required with %s.client: name the servers that are unreachable while %s is down", field, field, r.Client)
		}
		all := make(map[string]bool, len(r.NameServers))
		for _, s := range r.NameServers {
			all[strings.TrimSpace(s)] = true
		}
		for _, s := range r.ClientNameServers {
			if !all[strings.TrimSpace(s)] {
				return fmt.Errorf("%s.client_name_servers entry %q is not in %s.name_servers", field, s, field)
			}
		}
		if len(r.GatedNameServers()) == 0 {
			return fmt.Errorf("%s: every name_server is gated on %s — at least one server (the pilot's own DNS) must stay so the rule is never emptied", field, r.Client)
		}
	}
	return nil
}

// validateHostFallback refuses entries the guard could never use: it works on
// exact host names (a suffix has no address of its own) and asks the DNS that
// the generated sing-box config serves.
func (c *Config) validateHostFallback() error {
	if len(c.HostFallback.Names) == 0 {
		return nil
	}
	if c.SingBox.ConfigMode != SingBoxConfigModeAuto {
		return fmt.Errorf("host_fallback requires singbox.config_mode: auto")
	}
	for i, name := range c.HostFallback.Names {
		if !isExactHostName(name) {
			return fmt.Errorf("host_fallback.names[%d] %q is not a full host name (example: intranet.corp.example; no wildcard, suffix, address or port)", i, name)
		}
	}
	return nil
}

func isExactHostName(name string) bool {
	if len(name) > 253 || !strings.Contains(name, ".") || net.ParseIP(name) != nil {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '-' && r != '_' {
				return false
			}
		}
	}
	return true
}

// dnsServersVia lists the dns.servers[].tag entries whose detour is the
// client (normalized `via:<client>` form).
func (c *Config) dnsServersVia(client string) []string {
	var out []string
	for _, s := range c.DNS.Servers {
		if s.Detour == "via:"+client {
			out = append(out, s.Tag)
		}
	}
	return out
}

// validateRouteMatch checks the network / port / port_range fields added by
// B55a. Existing matchers (domain_suffix / ip_cidr / geoip / process_name) are
// pass-through — sing-box validates them itself, so we only guard the new
// numeric ones where a typo (e.g. `port: [80443]`) would otherwise surface as
// a confusing sing-box FATAL at startup.
func validateRouteMatch(idx int, m RouteMatch) error {
	for j, n := range m.Network {
		switch n {
		case "tcp", "udp":
		default:
			return fmt.Errorf("routing.rules[%d].match.network[%d] = %q: must be %q or %q", idx, j, n, "tcp", "udp")
		}
	}
	for j, p := range m.Port {
		if p < 1 || p > 65535 {
			return fmt.Errorf("routing.rules[%d].match.port[%d] = %d: must be 1..65535", idx, j, p)
		}
	}
	for j, pr := range m.PortRange {
		if err := validatePortRange(pr); err != nil {
			return fmt.Errorf("routing.rules[%d].match.port_range[%d] = %q: %w", idx, j, pr, err)
		}
	}
	for j, rs := range m.RuleSet {
		if strings.TrimSpace(rs) == "" {
			return fmt.Errorf("routing.rules[%d].match.rule_set[%d] is empty", idx, j)
		}
	}
	return nil
}

// KillswitchPrefixes returns the IPv4 networks of one rule's ip_cidr list,
// masked (a bare address counts as /32); IPv6 and unparsable entries are
// skipped — sing-box reports the latter itself.
func KillswitchPrefixes(m RouteMatch) []netip.Prefix {
	var out []netip.Prefix
	for _, raw := range m.IPCidr {
		s := strings.TrimSpace(raw)
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				continue
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if !p.Addr().Is4() {
			continue
		}
		out = append(out, p.Masked())
	}
	return out
}

// validateKillswitchRule (B264): the firewall rule blocks the rule's networks
// from every local address except the sing-box TUN, so the route itself must
// leave the host from somewhere else — a policy exit (tag:) or a proxy
// client's own upstream. `direct`, or a tunnel client sing-box dials through
// its adapter, would be blocked by the very rule meant to protect it.
func (c *Config) validateKillswitchRule(idx int, r RouteRule) ([]string, error) {
	field := fmt.Sprintf("routing.rules[%d].killswitch", idx)
	var warnings []string
	if len(KillswitchPrefixes(r.Match)) == 0 {
		return nil, fmt.Errorf("%s needs at least one IPv4 entry in match.ip_cidr: the firewall rule is built from those networks (domains cannot be firewalled)", field)
	}
	for _, raw := range r.Match.IPCidr {
		if p, err := netip.ParsePrefix(strings.TrimSpace(raw)); err == nil && p.Addr().Is6() {
			warnings = append(warnings, fmt.Sprintf("config: %s does not cover %s — the sing-box TUN is IPv4-only, so only the IPv4 entries are firewalled", field, raw))
		}
	}
	if len(r.Match.DomainSuffix) > 0 || len(r.Match.Port) > 0 || len(r.Match.PortRange) > 0 || len(r.Match.Network) > 0 {
		warnings = append(warnings, fmt.Sprintf("config: %s covers the whole ip_cidr networks on every port and protocol, wider than the rule's other match fields", field))
	}
	switch out := r.Outbound; {
	case out == "direct":
		return warnings, fmt.Errorf("%s with outbound direct: sing-box would dial these networks from the uplink address the firewall rule blocks — route them through a policy exit (tag:<outbound>) or a proxy client", field)
	case strings.HasPrefix(out, "via:"):
		return warnings, c.checkFallbackChain(field, out, true)
	}
	return warnings, nil
}

// Each via: fallback selects the next client's selector, so simultaneous
// failures can reach every hop in the chain.
func (c *Config) checkFallbackChain(field, ref string, killswitch bool) error {
	seen := make(map[string]bool)
	for strings.HasPrefix(ref, "via:") {
		name := strings.TrimPrefix(ref, "via:")
		if seen[name] {
			return fmt.Errorf("%s: on_down fallback cycle at client %q", field, name)
		}
		seen[name] = true
		spec := c.Clients[name]
		if killswitch && spec.Type == TypeTunnel {
			return fmt.Errorf("%s routes through tunnel client %q: sing-box dials these networks from its adapter address, which the firewall rule blocks — only a policy exit (tag:<outbound>) or a proxy client may carry a killswitch rule", field, name)
		}
		ref = spec.OnDown.Outbound
	}
	return nil
}

// validatePortRange parses sing-box "<lo>:<hi>" form. Empty bound = open
// (1 / 65535). Both bounds empty (":") is rejected — that is "no constraint",
// which the user expresses by omitting port_range entirely.
func validatePortRange(s string) error {
	idx := strings.IndexByte(s, ':')
	if idx < 0 {
		return fmt.Errorf("missing %q separator (expected %q)", ":", "<lo>:<hi>")
	}
	loStr, hiStr := strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:])
	if loStr == "" && hiStr == "" {
		return fmt.Errorf("both bounds empty — omit port_range instead")
	}
	lo, hi := 1, 65535
	if loStr != "" {
		v, err := strconv.Atoi(loStr)
		if err != nil {
			return fmt.Errorf("lo bound %q is not an integer", loStr)
		}
		if v < 1 || v > 65535 {
			return fmt.Errorf("lo bound %d: must be 1..65535", v)
		}
		lo = v
	}
	if hiStr != "" {
		v, err := strconv.Atoi(hiStr)
		if err != nil {
			return fmt.Errorf("hi bound %q is not an integer", hiStr)
		}
		if v < 1 || v > 65535 {
			return fmt.Errorf("hi bound %d: must be 1..65535", v)
		}
		hi = v
	}
	if lo > hi {
		return fmt.Errorf("lo %d > hi %d", lo, hi)
	}
	return nil
}

func (c *Config) validateAccessGroups() ([]string, error) {
	if c.SingBox.ConfigMode != SingBoxConfigModeAuto || len(c.AccessGroups) == 0 {
		return nil, nil
	}
	var warnings []string
	seenDefault := ""
	for name, group := range c.AccessGroups {
		field := "access_groups." + name + ".via"
		via := NormalizeAccessGroupVia(group.Via)
		hasPolicy := group.Default || len(group.Domains) > 0 || len(group.IPCidrs) > 0 || len(group.DNS.Servers) > 0
		if via == "" {
			if hasPolicy {
				return warnings, fmt.Errorf("%s is required when access group has routes, dns, or default=true", field)
			}
			continue
		}
		if err := c.checkOutboundRef(field, via); err != nil {
			return warnings, err
		}
		// Same restriction as routing.default: a default access group feeds
		// resolveDefaultOutbound, and the hot-switch selector carries client
		// outbounds only.
		if group.Default && strings.HasPrefix(via, "tag:") {
			return warnings, fmt.Errorf("%s = %q: tag:<extra-outbound> is not allowed on the default access group; default egress wants direct | block | via:<client>", field, via)
		}
		for i, cidr := range group.IPCidrs {
			v := strings.TrimSpace(cidr)
			if v == "" {
				return warnings, fmt.Errorf("access_groups.%s.ip_cidrs[%d] is empty", name, i)
			}
			// B71: previously only emptiness was checked. Bad CIDRs (`10.0.0.0/33`,
			// `192.168.7.0` without /N, raw garbage) reached the access-group
			// generator and produced confusing downstream failures.
			if _, _, err := net.ParseCIDR(v); err != nil {
				return warnings, fmt.Errorf("access_groups.%s.ip_cidrs[%d] = %q: not a valid CIDR", name, i, cidr)
			}
		}
		for i, domain := range group.Domains {
			if strings.TrimSpace(domain) == "" {
				return warnings, fmt.Errorf("access_groups.%s.domains[%d] is empty", name, i)
			}
		}
		for i, server := range group.DNS.Servers {
			if strings.TrimSpace(server) == "" {
				return warnings, fmt.Errorf("access_groups.%s.dns.servers[%d] is empty", name, i)
			}
		}
		if group.Default {
			if seenDefault != "" {
				return warnings, fmt.Errorf("access_groups.%s.default conflicts with access_groups.%s.default; only one access group can be default", name, seenDefault)
			}
			seenDefault = name
			if c.Routing.Default != "" {
				warnings = append(warnings, "config: access_groups default overrides routing.default in generated sing-box policy")
			}
		}
	}
	return warnings, nil
}

// NormalizeAccessGroupVia canonicalises an access-group / DNS via reference:
// bare client names gain the "via:" prefix; "direct", "block", already-
// prefixed ("via:" / "tag:") and empty values pass through. Single canonical
// copy (B44) — sbgen and routediag use this too.
func NormalizeAccessGroupVia(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || v == "direct" || v == "block" || strings.HasPrefix(v, "via:") || strings.HasPrefix(v, "tag:") {
		return v
	}
	return "via:" + v
}

func normalizeDNSVia(c *Config) {
	if c == nil {
		return
	}
	for i := range c.DNS.Servers {
		c.DNS.Servers[i].Detour = NormalizeAccessGroupVia(c.DNS.Servers[i].Detour)
	}
}

// checkOutboundRef validates that ref is one of `direct`, `block`,
// `via:<client>` where <client> exists in c.Clients, or `tag:<outbound>`
// where <outbound> is a tag declared in singbox.overrides.extra_outbounds.
func (c *Config) checkOutboundRef(field, ref string) error {
	switch ref {
	case "direct", "block":
		return nil
	}
	if strings.HasPrefix(ref, "tag:") {
		name := strings.TrimPrefix(ref, "tag:")
		if name == "" {
			return fmt.Errorf("%s: tag:<outbound> requires an outbound tag", field)
		}
		if !c.HasExtraOutboundTag(name) {
			return fmt.Errorf("%s = %q references unknown singbox.overrides.extra_outbounds tag %q", field, ref, name)
		}
		return nil
	}
	if !strings.HasPrefix(ref, "via:") {
		return fmt.Errorf("%s = %q (want direct | block | via:<client> | tag:<extra-outbound>)", field, ref)
	}
	name := strings.TrimPrefix(ref, "via:")
	if name == "" {
		return fmt.Errorf("%s: via:<client> requires a client name", field)
	}
	if _, ok := c.Clients[name]; !ok {
		return fmt.Errorf("%s = %q references unknown client %q", field, ref, name)
	}
	return nil
}

// HasExtraOutboundTag reports whether singbox.overrides.extra_outbounds
// declares an outbound whose tag equals name. `tag:<name>` outbound
// references (routing.rules, dns.servers[].via, non-default access groups)
// resolve against this set.
//
// The match is byte-exact on purpose: sbgen appends extra_outbounds to the
// generated JSON verbatim, so a trim-tolerant match here would accept a
// reference that the emitted config cannot resolve — validation green, then
// sing-box refusing to start (B138). validateOverrideTags rejects padded tags
// on load, so the exact match only ever bites a reference that is genuinely
// spelled differently from the declared tag.
func (c *Config) HasExtraOutboundTag(name string) bool {
	for _, ob := range c.SingBox.Overrides.ExtraOutbounds {
		if tag, _ := ob["tag"].(string); tag == name {
			return true
		}
	}
	return false
}

// validateOverrideTags rejects singbox.overrides.extra_inbounds /
// extra_outbounds entries whose `tag` carries leading or trailing whitespace.
// Those maps are appended to the generated sing-box JSON exactly as written,
// while every reference to them (`tag:<name>` outbound refs, `inbound` match
// lists in extra_route_rules) is matched byte-exact — so a padded tag yields
// an entry nothing can name, and the failure surfaces as an opaque sing-box
// start error instead of a ConfigError on load (B138). The message quotes the
// tag so the invisible character is visible in the error itself.
func (c *Config) validateOverrideTags() error {
	for _, set := range []struct {
		field string
		items []map[string]any
	}{
		{"singbox.overrides.extra_inbounds", c.SingBox.Overrides.ExtraInbounds},
		{"singbox.overrides.extra_outbounds", c.SingBox.Overrides.ExtraOutbounds},
	} {
		for i, item := range set.items {
			tag, ok := item["tag"].(string)
			if !ok {
				continue
			}
			if strings.TrimSpace(tag) != tag {
				return fmt.Errorf("%s[%d].tag = %q has leading/trailing whitespace: tags are matched exactly, so nothing could reference this entry", set.field, i, tag)
			}
		}
	}
	return nil
}

// NormalizeKind returns the diagnostic identity hint; unknown and empty kinds
// behave like generic clients. Physical validation and routing use Type only.
func NormalizeKind(k string) string {
	switch k {
	case KindGeneric, KindV2rayN, KindKaring, KindHiddify, KindThrone, KindHapp, KindCisco, KindOpenVPN, KindAmneziaWG:
		return k
	default:
		return KindGeneric
	}
}

// IsProxySelfTunKind reports whether the kind names a proxy-shaped client
// that maintains its own TUN adapter and is known to ignore "TUN off" UI
// flags often enough that a lifecycle-bound disable guard is warranted.
// Used by doctor diagnostics (checkKaringTunGuard) and by the TUI guard
// indicator. Tunnel-shaped clients (cisco/openvpn/amneziawg) MUST NOT be
// in this set — sing-box routes traffic into them via bind_interface.
func IsProxySelfTunKind(kind string) bool {
	switch NormalizeKind(kind) {
	case KindKaring, KindV2rayN, KindHiddify, KindThrone, KindHapp:
		return true
	default:
		return false
	}
}

func NormalizeRunBy(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", RunByUser, RunByMaster, RunByCLI:
		return strings.ToLower(strings.TrimSpace(v))
	case "attach":
		return RunByUser
	case "launch":
		return RunByMaster
	case "cli_control":
		return RunByCLI
	default:
		return strings.TrimSpace(v)
	}
}

func NormalizeClientColor(c string) string {
	return strings.ToLower(strings.TrimSpace(c))
}

func validClientColor(c string) bool {
	switch NormalizeClientColor(c) {
	case "",
		ClientColorBlack, ClientColorRed, ClientColorGreen, ClientColorYellow,
		ClientColorBlue, ClientColorMagenta, ClientColorCyan, ClientColorWhite,
		ClientColorBrightBlack, ClientColorBrightRed, ClientColorBrightGreen, ClientColorBrightYellow,
		ClientColorBrightBlue, ClientColorBrightMagenta, ClientColorBrightCyan, ClientColorBrightWhite:
		return true
	}
	return false
}

func validateClient(name string, s ClientSpec) ([]string, error) {
	var warnings []string
	if s.deprecatedModeUsed {
		warnings = append(warnings,
			fmt.Sprintf("config: clients.%s.mode is deprecated; use clients.%s.run_by: %s", name, name, s.RunBy))
	}
	switch s.RunBy {
	case RunByMaster, RunByUser, RunByCLI:
	case "":
		return nil, fmt.Errorf("client %q: run_by is required (user | master | cli)", name)
	default:
		return nil, fmt.Errorf("client %q: unknown run_by %q (want user | master | cli)", name, s.RunBy)
	}

	switch s.Type {
	case TypeTunnel:
		if s.Adapter == "" {
			return nil, fmt.Errorf("client %q: adapter is required for tunnel type", name)
		}
	case TypeProxy:
		if s.Port <= 0 {
			return nil, fmt.Errorf("client %q: port > 0 is required for proxy type", name)
		}
		if s.Port > 65535 {
			return nil, fmt.Errorf("client %q: port %d exceeds 65535", name, s.Port)
		}
		for _, p := range s.SiblingPorts {
			if p <= 0 || p > 65535 {
				return nil, fmt.Errorf("client %q: sibling_ports entry %d is not a valid TCP port", name, p)
			}
			if p == s.Port {
				warnings = append(warnings,
					fmt.Sprintf("client %q: sibling_ports repeats port %d (the port the pilot dials); dropped", name, p))
			}
		}
		if s.AdapterWatcher {
			warnings = append(warnings,
				fmt.Sprintf("client %q: adapter_watcher=true ignored for proxy type (layer-2 check is tunnel-only)", name))
		}
	case "":
		return nil, fmt.Errorf("client %q: type is required (tunnel | proxy)", name)
	default:
		return nil, fmt.Errorf("client %q: unknown type %q", name, s.Type)
	}

	if !validClientColor(s.Color) {
		return nil, fmt.Errorf("client %q: unknown color %q (want black | red | green | yellow | blue | magenta | cyan | white | brightblack | brightred | brightgreen | brightyellow | brightblue | brightmagenta | brightcyan | brightwhite)", name, s.Color)
	}

	switch s.RunBy {
	case RunByMaster:
		if s.Path == "" {
			return nil, fmt.Errorf("client %q: path is required for run_by=master", name)
		}
		switch s.Stop {
		case "", StopCtrlBreak, StopKill:
		default:
			return nil, fmt.Errorf("client %q: unknown stop %q (want ctrl_break | kill)", name, s.Stop)
		}
	case RunByCLI:
		if s.CLI == "" {
			return nil, fmt.Errorf("client %q: cli is required for run_by=cli", name)
		}
		if len(s.ConnectArgs) == 0 {
			return nil, fmt.Errorf("client %q: connect_args is required for run_by=cli", name)
		}
	}

	return warnings, nil
}
