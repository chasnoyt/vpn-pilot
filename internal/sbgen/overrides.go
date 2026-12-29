package sbgen

import (
	"encoding/json"
	"fmt"
	"strings"

	jsonpatch "github.com/evanphx/json-patch/v5"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/vpnconfig"
)

// DryRun validates that a auto-config config can be assembled into a
// sing-box JSON without actually writing anything to disk. Runs the same
// Build → applyOverrides pipeline Write uses; any error returned here is
// exactly the error the orchestrator would surface as a ConfigError at
// runtime. Used by doctor's generator-dry-run check to catch problems
// before sing-box is asked to start.
//
// Returns nil when the pipeline succeeds. Callers should ignore the
// returned map — it's intentionally discarded here.
func DryRun(cfg *config.Config, profile string, vpnProfiles []vpnconfig.Profile) error {
	base, err := Build(cfg, profile, vpnProfiles)
	if err != nil {
		return err
	}
	if _, err := applyOverrides(base, cfg.SingBox.Overrides, buildExperimental(cfg)); err != nil {
		return err
	}
	return nil
}

// applyOverrides layers auto-config user escape hatches on top of the
// generator output. Two layers, applied in order:
//
//  1. Typed append — raw maps appended to inbounds / outbounds / route.rules
//     / dns.rules. Duplicate tag with a generated or previously-appended
//     entry is rejected before any mutation is visible.
//  2. JSON Patch (RFC 6902) — surgical edits via evanphx/json-patch/v5.
//     Applied on the post-append shape so a patch can reference an
//     extra_outbound added above.
//
// On any error the caller sees no partial state: validation for typed
// append runs before mutation, and patch failures return the
// pre-patch map (which is itself a freshly-appended copy). Callers
// treat any returned error as a ConfigError.
// wantExperimental is buildExperimental(cfg) — the experimental block the
// generator emitted (or nil when clash_api is disabled / in tests that do not
// exercise it). It is threaded in so ensureClashAPI can re-assert the read-only
// clash_api controller after user patches, mirroring how ensureDNSStormGuard
// re-asserts route.rules[0].
func applyOverrides(base map[string]any, ov config.Overrides, wantExperimental map[string]any) (map[string]any, error) {
	if ov.IsZero() {
		return base, nil
	}

	if err := checkTagCollisions(base, ov); err != nil {
		return nil, err
	}

	if len(ov.ExtraInbounds) > 0 {
		base["inbounds"] = appendMaps(base["inbounds"], ov.ExtraInbounds)
	}
	if len(ov.ExtraOutbounds) > 0 {
		base["outbounds"] = appendMaps(base["outbounds"], ov.ExtraOutbounds)
	}
	if len(ov.ExtraRouteRules) > 0 {
		route, _ := base["route"].(map[string]any)
		if route == nil {
			route = map[string]any{}
			base["route"] = route
		}
		route["rules"] = appendMaps(route["rules"], ov.ExtraRouteRules)
	}
	if len(ov.ExtraDNSRules) > 0 {
		dns, _ := base["dns"].(map[string]any)
		if dns == nil {
			dns = map[string]any{}
			base["dns"] = dns
		}
		dns["rules"] = appendMaps(dns["rules"], ov.ExtraDNSRules)
	}

	if len(ov.Patches) == 0 {
		return ensureClashAPI(ensureFailClosedDNSDropRuleLast(ensureFailClosedDropRuleLast(ensureDNSStormGuard(base))), wantExperimental), nil
	}

	doc, err := json.Marshal(base)
	if err != nil {
		return nil, fmt.Errorf("overrides: marshal base: %w", err)
	}
	patchJSON, err := json.Marshal(ov.Patches)
	if err != nil {
		return nil, fmt.Errorf("overrides: marshal patches: %w", err)
	}
	patch, err := jsonpatch.DecodePatch(patchJSON)
	if err != nil {
		return nil, fmt.Errorf("overrides: decode patches: %w", err)
	}
	patched, err := patch.Apply(doc)
	if err != nil {
		return nil, fmt.Errorf("overrides: apply patches: %w", err)
	}
	var out map[string]any
	if err := json.Unmarshal(patched, &out); err != nil {
		return nil, fmt.Errorf("overrides: unmarshal patched: %w", err)
	}
	return ensureClashAPI(ensureFailClosedDNSDropRuleLast(ensureFailClosedDropRuleLast(ensureDNSStormGuard(out))), wantExperimental), nil
}

// ensureFailClosedDropRuleLast re-anchors the fail-closed drop rule at the
// very end of route.rules after user overrides: extra_route_rules append
// BEHIND the generator's rules, and an armed match-every-IP rule sitting
// before a user's LAN-direct or process-bypass rule would cut exactly the
// traffic those rules exist to protect during an outage. Reposition-only —
// the rule is emitted by Build solely in fail-closed mode, and this helper
// has no config to consult, so it never creates one.
func ensureFailClosedDropRuleLast(root map[string]any) map[string]any {
	if root == nil {
		return root
	}
	route, _ := root["route"].(map[string]any)
	if route == nil {
		return root
	}
	existing := routeRulesAsAny(route["rules"])
	rules := make([]any, 0, len(existing))
	var drop any
	for _, item := range existing {
		if rule, ok := item.(map[string]any); ok && isFailClosedDropRule(rule) {
			drop = item // keep the last copy if patches duplicated it
			continue
		}
		rules = append(rules, item)
	}
	if drop == nil {
		return root
	}
	route["rules"] = append(rules, drop)
	return root
}

func isFailClosedDropRule(rule map[string]any) bool {
	if stringField(rule["action"]) != "reject" {
		return false
	}
	for _, tag := range stringListField(rule["rule_set"]) {
		if tag == FailClosedRuleSetTag {
			return true
		}
	}
	return false
}

// ensureFailClosedDNSDropRuleLast is the dns.rules twin of
// ensureFailClosedDropRuleLast: user extra_dns_rules append behind the
// generator's rules, and a terminal drop sitting before a corp-resolver rule
// would silence exactly the resolution that must survive an armed outage.
// Reposition-only, same as its route sibling.
func ensureFailClosedDNSDropRuleLast(root map[string]any) map[string]any {
	if root == nil {
		return root
	}
	dns, _ := root["dns"].(map[string]any)
	if dns == nil {
		return root
	}
	existing := routeRulesAsAny(dns["rules"])
	rules := make([]any, 0, len(existing))
	var drop any
	for _, item := range existing {
		if rule, ok := item.(map[string]any); ok && isFailClosedDNSDropRule(rule) {
			drop = item // keep the last copy if patches duplicated it
			continue
		}
		rules = append(rules, item)
	}
	if drop == nil {
		return root
	}
	dns["rules"] = append(rules, drop)
	return root
}

func isFailClosedDNSDropRule(rule map[string]any) bool {
	if stringField(rule["action"]) != "reject" {
		return false
	}
	for _, tag := range stringListField(rule["rule_set"]) {
		if tag == FailClosedDNSRuleSetTag {
			return true
		}
	}
	return false
}

// ensureClashAPI re-asserts the read-only clash_api controller after user
// patches. AGENTS invariant: `singbox.overrides.patches` may relocate or harden
// the listener but must NOT disable it — the transparency panels (Live
// connections / Flow Hub) read from it. want is the generator's experimental
// block (buildExperimental(cfg)); nil means clash_api is legitimately disabled
// in config, so nothing is forced on.
//
// Enforcement is narrow, matching the invariant text: restore the generator's
// clash_api only when a patch DISABLED it (removed the block, or left it without
// an external_controller). A patch that relocated the port or added a secret is
// left intact — those are the explicitly-allowed "relocate / harden" edits.
func ensureClashAPI(root map[string]any, want map[string]any) map[string]any {
	if root == nil || want == nil {
		return root
	}
	wantClash, ok := want["clash_api"].(map[string]any)
	if !ok {
		return root
	}
	exp, _ := root["experimental"].(map[string]any)
	if exp == nil {
		exp = map[string]any{}
		root["experimental"] = exp
	}
	cur, ok := exp["clash_api"].(map[string]any)
	if !ok || strings.TrimSpace(stringField(cur["external_controller"])) == "" {
		exp["clash_api"] = wantClash
	}
	return root
}

// ensureDNSStormGuard re-asserts the generated DNS-plane head of route.rules
// after user overrides: rules[0] hijacks queries to the TUN's own subnet into
// dns-out (B20 fix — without it port-53 bypass rules black-hole the Windows
// resolver's queries to the TUN's advertised DNS server), rules[1] is the
// resolver bypass sending port-53 traffic addressed to a live adapter
// resolver (dynamic rule-set) via direct — the destination-based successor
// of the old svchost/dnscache storm guard.
//
// Candidate dropping is by rule identity, not by position: a patched or
// duplicated copy of either rule is removed wherever it sits, while an
// unrelated rule a patch moved to index 0 is kept (the old blanket
// “drop whatever is first” heuristic was exactly the B20 foot-gun that made
// any generator prepend silently disappear).
func ensureDNSStormGuard(root map[string]any) map[string]any {
	if root == nil {
		return root
	}
	route, _ := root["route"].(map[string]any)
	if route == nil {
		route = map[string]any{}
		root["route"] = route
	}

	existing := routeRulesAsAny(route["rules"])
	// An insertion can push the original guard past the head. If it is
	// still identifiable, neither head slot needs a positional guess.
	guardFound := false
	for _, item := range existing {
		if rule, ok := item.(map[string]any); ok && isDNSResolverBypassRule(rule) && portIs53(rule["port"]) {
			guardFound = true
			break
		}
	}
	rules := make([]any, 0, len(existing)+2)
	rules = append(rules, tunPeerDNSRule(), dnsResolverBypassRule())
	for i, item := range existing {
		if shouldDropDNSStormGuardCandidate(i <= 1 && !guardFound, item) {
			continue
		}
		rules = append(rules, item)
	}
	route["rules"] = rules
	return root
}

func routeRulesAsAny(v any) []any {
	switch rules := v.(type) {
	case nil:
		return nil
	case []any:
		return rules
	case []map[string]any:
		out := make([]any, len(rules))
		for i, rule := range rules {
			out[i] = rule
		}
		return out
	default:
		return []any{rules}
	}
}

// shouldDropDNSStormGuardCandidate decides whether an existing rule is a
// stale/mutated copy of one of the two generated head rules and must yield to
// the freshly re-prepended pair. Four candidate classes:
//   - an exact (possibly round-tripped) TUN peer DNS hijack — dedup;
//   - any rule referencing the resolver bypass rule-set plus a port — the
//     current guard itself, patched or not, wherever it sits;
//   - any rule carrying a legacy guard process (svchost/dnscache) plus a
//     port — the pre-2026-08-31 process-based guard a user patch or an old
//     round-tripped config may still carry;
//   - a process_name+port rule in the head positions (index 0-1) the
//     generator owns — a patch that swapped the guard's process list leaves
//     this shape behind. The SAME shape appended by the user further down
//     (extra_route_rules) is deliberately kept: position is the only
//     provenance signal we have, and index 0-1 belong to the generator.
func shouldDropDNSStormGuardCandidate(suspectHead bool, item any) bool {
	rule, ok := item.(map[string]any)
	if !ok {
		return false
	}
	if isTUNPeerDNSRule(rule) {
		return true
	}
	_, hasPort := rule["port"]
	if isDNSResolverBypassRule(rule) {
		return hasPort
	}
	if ruleHasGuardProcess(rule) {
		return hasPort
	}
	// Head positions belong to the generator: a patched copy that lost its
	// identity (swapped process list under the old guard shape, swapped
	// rule-set tag under the current one) still gets cleared there.
	return suspectHead && hasPort && (ruleHasProcessName(rule) || ruleHasRuleSet(rule))
}

func ruleHasRuleSet(rule map[string]any) bool {
	return len(stringListField(rule["rule_set"])) > 0
}

// isDNSResolverBypassRule identifies (possibly round-tripped) copies of
// dnsResolverBypassRule by its rule-set reference.
func isDNSResolverBypassRule(rule map[string]any) bool {
	for _, tag := range stringListField(rule["rule_set"]) {
		if tag == DNSResolverRuleSetTag {
			return true
		}
	}
	return false
}

// isTUNPeerDNSRule identifies (possibly round-tripped) copies of
// tunPeerDNSRule so ensureDNSStormGuard can deduplicate its own prepend.
func isTUNPeerDNSRule(rule map[string]any) bool {
	if !portIs53(rule["port"]) || stringField(rule["outbound"]) != tagDNS {
		return false
	}
	cidrs := stringListField(rule["ip_cidr"])
	return len(cidrs) == 1 && cidrs[0] == tunDNSSubnet()
}

func ruleHasGuardProcess(rule map[string]any) bool {
	for _, proc := range stringListField(rule["process_name"]) {
		if isDNSStormGuardProcess(proc) {
			return true
		}
	}
	return false
}

func ruleHasProcessName(rule map[string]any) bool {
	_, ok := rule["process_name"]
	return ok
}

func isDNSStormGuardProcess(proc string) bool {
	for _, guardProc := range dnsStormGuardProcesses {
		if strings.EqualFold(strings.TrimSpace(proc), guardProc) {
			return true
		}
	}
	return false
}

func stringListField(v any) []string {
	switch values := v.(type) {
	case string:
		return []string{values}
	case []string:
		return values
	case []any:
		out := make([]string, 0, len(values))
		for _, value := range values {
			if s, ok := value.(string); ok {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func portIs53(v any) bool {
	return strings.TrimSpace(fmt.Sprint(v)) == "53"
}

func stringField(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s
}

// appendMaps concatenates extras onto an existing inbound/outbound/rules
// slice. The base slice may be any of: nil (key absent), []map[string]any
// (generator's native shape), or []any (post-roundtrip shape). We always
// return []any so downstream consumers (Render, JSON marshal) see a single
// shape — the type variance existed before J6 and Render tolerates both,
// but unifying here keeps the JSON Patch step simpler.
func appendMaps(existing any, extras []map[string]any) []any {
	var out []any
	switch ex := existing.(type) {
	case nil:
		out = make([]any, 0, len(extras))
	case []any:
		out = ex
	case []map[string]any:
		out = make([]any, len(ex), len(ex)+len(extras))
		for i, m := range ex {
			out[i] = m
		}
	default:
		out = []any{ex}
	}
	for _, m := range extras {
		out = append(out, m)
	}
	return out
}

// checkTagCollisions rejects duplicate "tag" values across the union of
// generated inbounds/outbounds and the user's extra_inbounds/extra_outbounds.
// Generator emits "tun-in" as the TUN inbound tag and one tag per client
// plus "direct" / "block"; a user override with the same tag would silently
// shadow or conflict with the generator's intent, which is exactly the
// drift we're trying to eliminate. Failing early keeps mutations atomic —
// no half-applied overrides visible on error.
func checkTagCollisions(base map[string]any, ov config.Overrides) error {
	if err := checkTagSet("inbounds", base["inbounds"], ov.ExtraInbounds); err != nil {
		return err
	}
	if err := checkTagSet("outbounds", base["outbounds"], ov.ExtraOutbounds); err != nil {
		return err
	}
	return nil
}

func checkTagSet(kind string, existing any, extras []map[string]any) error {
	seen := make(map[string]bool)
	collectTags(existing, seen)
	for i, m := range extras {
		tag, ok := m["tag"].(string)
		if !ok || tag == "" {
			continue
		}
		if seen[tag] {
			return fmt.Errorf("overrides.extra_%s[%d]: duplicate tag %q (collides with a generated or previously-listed entry)", kind, i, tag)
		}
		seen[tag] = true
	}
	return nil
}

func collectTags(v any, into map[string]bool) {
	switch s := v.(type) {
	case []map[string]any:
		for _, m := range s {
			if tag, ok := m["tag"].(string); ok && tag != "" {
				into[tag] = true
			}
		}
	case []any:
		for _, item := range s {
			if m, ok := item.(map[string]any); ok {
				if tag, ok := m["tag"].(string); ok && tag != "" {
					into[tag] = true
				}
			}
		}
	}
}
