package sbgen

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"singbox-watchdog/internal/config"
)

// ImportSuggest does a best-effort JSON→YAML translation of an existing
// sing-box config. Used by the wizard's Convert manual-to-auto action: the
// returned *config.Config carries what Build can re-emit (TUN inbound name,
// direct/socks outbounds, simple route.rules), while everything else is
// surfaced as a human-readable warning so the user can decide whether to
// hand-port it into singbox.overrides.patches.
//
// The returned config fragment only touches SingBox, Clients, Profiles, and
// Routing — callers are expected to merge it into an existing wizard
// Config, not replace the whole thing. ConfigMode is set to auto;
// EffectivePath is left empty (applyDefaults picks it up).
//
// Unrecognised top-level sections (log, dns, experimental, ntp, endpoints,
// certificate) are reported as warnings rather than silently dropped —
// importing partial state would surprise users who counted on those
// settings.
func ImportSuggest(raw []byte) (*config.Config, []string, error) {
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		return nil, nil, fmt.Errorf("parse sing-box JSON: %w", err)
	}

	cfg := &config.Config{}
	cfg.SingBox.ConfigMode = config.SingBoxConfigModeAuto

	var warns []string
	seen := map[string]bool{}

	// --- inbounds: only tun-type is lifted; extras go to warnings. ---
	if v, ok := root["inbounds"]; ok {
		seen["inbounds"] = true
		for i, it := range asMaps(v) {
			switch it["type"] {
			case "tun":
				if name, _ := it["interface_name"].(string); name != "" {
					cfg.SingBox.TUNInterface = name
				}
			default:
				warns = append(warns, fmt.Sprintf("inbound #%d type=%v not covered by generator — move to overrides.extra_inbounds", i, it["type"]))
			}
		}
	}
	if cfg.SingBox.TUNInterface == "" {
		cfg.SingBox.TUNInterface = config.DefaultTUNInterface
		warns = append(warns, "no tun inbound found; defaulting tun_interface="+config.DefaultTUNInterface)
	}

	// --- outbounds: direct with bind_interface → tunnel client;
	//                 socks/http on 127.0.0.1 → proxy client. ---
	clients := map[string]config.ClientSpec{}
	var clientOrder []string
	if v, ok := root["outbounds"]; ok {
		seen["outbounds"] = true
		for i, it := range asMaps(v) {
			tag, _ := it["tag"].(string)
			typ, _ := it["type"].(string)
			switch typ {
			case "direct":
				if bif, _ := it["bind_interface"].(string); bif != "" && tag != "" && tag != tagDirect {
					clients[tag] = config.ClientSpec{
						RunBy:   config.RunByUser,
						Type:    config.TypeTunnel,
						Adapter: bif,
					}
					clientOrder = append(clientOrder, tag)
				}
			case "socks", "http":
				server, _ := it["server"].(string)
				port, _ := asInt(it["server_port"])
				if tag != "" && server == "127.0.0.1" && port > 0 {
					clients[tag] = config.ClientSpec{
						RunBy: config.RunByUser,
						Type:  config.TypeProxy,
						Port:  port,
					}
					clientOrder = append(clientOrder, tag)
				} else {
					warns = append(warns, fmt.Sprintf("outbound #%d %s: non-loopback proxy (server=%q port=%v) — move to overrides.extra_outbounds", i, typ, server, it["server_port"]))
				}
			case "block":
				// Built-in; generator emits it automatically.
			default:
				warns = append(warns, fmt.Sprintf("outbound #%d type=%q tag=%q not covered by generator — move to overrides.extra_outbounds", i, typ, tag))
			}
		}
	}
	if len(clients) > 0 {
		cfg.Clients = clients
		cfg.Profiles = map[string][]string{"imported": append([]string{}, clientOrder...)}
		cfg.DefaultProfile = "imported"
	}

	// --- route: final + rules. ---
	if v, ok := root["route"].(map[string]any); ok {
		seen["route"] = true
		if final, _ := v["final"].(string); final != "" {
			cfg.Routing.Default = outboundRefFor(final, clients)
		}
		for i, r := range asMaps(v["rules"]) {
			rule, unused, err := liftRouteRule(r, clients)
			if err != nil {
				warns = append(warns, fmt.Sprintf("route.rules[%d]: %v — rule skipped, move to overrides.extra_route_rules", i, err))
				continue
			}
			if len(unused) > 0 {
				warns = append(warns, fmt.Sprintf("route.rules[%d]: fields %s not covered by generator — consider overrides.extra_route_rules", i, strings.Join(unused, ", ")))
			}
			cfg.Routing.Rules = append(cfg.Routing.Rules, rule)
		}
	}

	for _, k := range sortedMapKeys(root) {
		if seen[k] {
			continue
		}
		switch k {
		case "log":
			// Generator emits `log.level: info` by default; anything else is user preference.
			warns = append(warns, "log section not imported — generator emits a default; move custom fields to overrides.patches")
		default:
			warns = append(warns, fmt.Sprintf("section %q not covered by import — move to overrides.patches", k))
		}
	}

	return cfg, warns, nil
}

// liftRouteRule converts one sing-box rule into a config.RouteRule plus a
// list of unused (non-covered) keys. Errors only when we can't determine
// an outbound reference.
func liftRouteRule(r map[string]any, clients map[string]config.ClientSpec) (config.RouteRule, []string, error) {
	var match config.RouteMatch
	unused := []string{}

	covered := map[string]bool{"outbound": true}
	if ds, ok := r["domain_suffix"]; ok {
		covered["domain_suffix"] = true
		match.DomainSuffix = asStrings(ds)
	}
	if ip, ok := r["ip_cidr"]; ok {
		covered["ip_cidr"] = true
		match.IPCidr = asStrings(ip)
	}
	if gi, ok := r["geoip"]; ok {
		covered["geoip"] = true
		match.GeoIP = asStrings(gi)
	}
	if pn, ok := r["process_name"]; ok {
		covered["process_name"] = true
		match.ProcessName = asStrings(pn)
	}
	for _, k := range sortedMapKeys(r) {
		if !covered[k] {
			unused = append(unused, k)
		}
	}
	ref, _ := r["outbound"].(string)
	if ref == "" {
		return config.RouteRule{}, unused, fmt.Errorf("missing outbound")
	}
	return config.RouteRule{Match: match, Outbound: outboundRefFor(ref, clients)}, unused, nil
}

// outboundRefFor rewrites a sing-box outbound tag into a YAML outbound ref.
// Known generator tags map to their keywords; client tags get "via:" prefix.
func outboundRefFor(tag string, clients map[string]config.ClientSpec) string {
	switch tag {
	case tagDirect:
		return "direct"
	case tagBlock:
		return "block"
	}
	if _, ok := clients[tag]; ok {
		return "via:" + tag
	}
	// Unknown — keep the raw tag so validate() flags it rather than silently drop.
	return tag
}

func asMaps(v any) []map[string]any {
	switch s := v.(type) {
	case []any:
		out := make([]map[string]any, 0, len(s))
		for _, it := range s {
			if m, ok := it.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	case []map[string]any:
		return s
	}
	return nil
}

func asStrings(v any) []string {
	switch s := v.(type) {
	case []any:
		out := make([]string, 0, len(s))
		for _, it := range s {
			if str, ok := it.(string); ok {
				out = append(out, str)
			}
		}
		return out
	case []string:
		return append([]string{}, s...)
	}
	return nil
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case float64:
		return int(n), true
	case int:
		return n, true
	case int64:
		return int(n), true
	}
	return 0, false
}

func sortedMapKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
