package probe

import (
	"fmt"
	"strings"

	"singbox-watchdog/internal/config"
)

// PredictedPath is the deterministic, network-free prediction of how a host
// flows through the supervisor's configuration. It is the data source behind
// the "Stack flow Live path" diagram and the routing portion of TraceURL.
//
// Every field can be derived from cfg + profile + host alone — no DNS lookup,
// no TCP probe, no live clash_api state. That keeps the prediction stable
// when the network is unhealthy and lets the UI render an honest "what would
// happen if I tried this URL right now" panel without side effects.
type PredictedPath struct {
	Host    string
	Profile string

	// DNS prediction (matches against cfg.DNS.Rules).
	DNSRuleIdx int            // -1 when no rule matched (default DNS chain)
	DNSRule    config.DNSRule // zero value if DNSRuleIdx == -1
	DNSServer  string         // resolved server tag for this host
	DNSDetour  string         // direct | block | via:<client>; empty when unknown

	// Route prediction (matches against cfg.Routing.Rules).
	RouteRuleIdx int              // -1 when no rule matched (default fallback)
	RouteRule    config.RouteRule // zero value when RouteRuleIdx == -1
	RouteDetail  string           // human-readable reason ("rule #N (...) -> via:karing")
	Outbound     string           // direct | block | via:<client> | "manual"

	// Client target (extracted from Outbound).
	Client     string
	ClientType string // "proxy" | "tunnel" | "" for direct/block/manual/missing client
	ClientPort int    // populated when ClientType == "proxy"
	Adapter    string // populated when ClientType == "tunnel"

	// ManualMode is true when sing-box config is owned by the user; the
	// supervisor cannot meaningfully predict the route in this case.
	ManualMode bool

	// Note carries any soft caveat (missing config, manual mode, etc.).
	Note string
}

// PredictPath derives the predicted DNS rule, route rule, outbound, and
// client surface for the given host using the static configuration only.
//
// host should already be lowercased and trimmed. Empty cfg or empty profile
// fall back to defaults (cfg.DefaultProfile, no rules), producing a valid
// PredictedPath rather than an error — the UI surfaces "unknown" cells.
func PredictPath(cfg *config.Config, profile, host string) PredictedPath {
	host = strings.Trim(strings.ToLower(strings.TrimSpace(host)), ".")
	pred := PredictedPath{
		Host:         host,
		Profile:      profile,
		DNSRuleIdx:   -1,
		RouteRuleIdx: -1,
	}
	if cfg == nil {
		pred.Note = "config snapshot unavailable; assuming direct"
		pred.Outbound = "direct"
		return pred
	}
	if pred.Profile == "" {
		pred.Profile = cfg.DefaultProfile
	}

	// DNS rule prediction. Only domain_suffix matchers are supported here —
	// they're the only DNS rule shape the YAML model exposes.
	for i, r := range cfg.DNS.Rules {
		if domainSuffixMatches(host, r.DomainSuffix) {
			pred.DNSRuleIdx = i
			pred.DNSRule = r
			pred.DNSServer = r.Server
			break
		}
	}
	if pred.DNSServer == "" && len(cfg.DNS.Servers) > 0 {
		pred.DNSServer = cfg.DNS.Servers[0].Tag
	}
	for _, srv := range cfg.DNS.Servers {
		if srv.Tag == pred.DNSServer {
			pred.DNSDetour = normalizeOutbound(srv.Detour)
			break
		}
	}

	// Manual mode short-circuits route prediction — sing-box JSON owned by
	// the user makes the YAML routing fields irrelevant.
	if cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		pred.ManualMode = true
		pred.Outbound = "manual"
		pred.RouteDetail = "manual config mode: supervisor does not interpret route policy"
		pred.Note = pred.RouteDetail
		return pred
	}

	// Route rule prediction.
	for i, rule := range cfg.Routing.Rules {
		if routeRuleMatches(rule.Match, host) {
			pred.RouteRuleIdx = i
			pred.RouteRule = rule
			pred.Outbound = normalizeOutbound(rule.Outbound)
			pred.RouteDetail = fmt.Sprintf("rule #%d (%s) -> %s",
				i+1, routeMatchForTrace(rule.Match), humanTraceOutbound(pred.Outbound))
			break
		}
	}
	if pred.Outbound == "" {
		out := normalizeOutbound(cfg.Routing.Default)
		if out == "" {
			out = fallbackOutbound(cfg, pred.Profile)
			pred.RouteDetail = "default fallback -> " + humanTraceOutbound(out)
		} else {
			pred.RouteDetail = "routing.default -> " + humanTraceOutbound(out)
		}
		pred.Outbound = out
	}

	// Client surface: only "via:<name>" outbounds attach to a client spec.
	if name := clientFromOutbound(pred.Outbound); name != "" {
		pred.Client = name
		if spec, ok := cfg.Clients[name]; ok {
			pred.ClientType = spec.Type
			pred.ClientPort = spec.Port
			pred.Adapter = spec.Adapter
		} else {
			pred.Note = fmt.Sprintf("client %q referenced by route is missing from config", name)
		}
	}

	return pred
}

// HotPathHosts returns the canonical set of hosts the Stack flow panel will
// pre-compute, in display order. Callers may extend it with corporate
// domains gleaned from probes or routing rules.
func HotPathHosts() []string {
	return []string{
		"www.gstatic.com",
		"github.com",
		"yandex.ru",
	}
}
