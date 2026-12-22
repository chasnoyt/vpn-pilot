package sbgen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"singbox-watchdog/internal/config"
)

// Semantic invariants of the generated sing-box config.
//
// Unlike the byte-for-byte golden tests (which break on any format change and
// only compare our output to itself), these assert *behavioral* properties of
// the routing/DNS plane: DNS is hijacked into sing-box, the storm guard stays
// first and survives applyOverrides (B20), DoH endpoints are rejected when
// opted in, split-DNS routes a domain to its server. They catch the regression
// class that bit us historically (B16/B17/B20/B50.2) and that goldens cannot
// see (a wrong-but-self-consistent config passes goldenCheck).
//
// ── B8 migration anchor ────────────────────────────────────────────────────
// These invariants are deliberately format-agnostic: they ask "does this rule
// hijack DNS / reject / bypass to direct" via the three predicates below. When
// the generator moves to the sing-box 1.13 action model (B8: dns/block
// outbounds removed), update ONLY these predicates — `outbound:"dns-out"` →
// `action:"hijack-dns"`, `outbound:"block"` → `action:"reject"`; `direct`
// stays a real outbound — and every invariant test keeps validating behavior
// through the format change. That is the whole point: behavioral coverage that
// survives B8 instead of goldens that get blindly regenerated.

func ruleHijacksDNS(rule map[string]any) bool {
	return rule["outbound"] == tagDNS // 1.13: rule["action"] == "hijack-dns"
}

func ruleRejects(rule map[string]any) bool {
	return rule["outbound"] == tagBlock // 1.13: rule["action"] == "reject"
}

func ruleBypassesDirect(rule map[string]any) bool {
	return rule["outbound"] == tagDirect // direct stays a real outbound in 1.13
}

// ── helpers ────────────────────────────────────────────────────────────────

func isStormGuardRule(rule map[string]any) bool {
	if _, hasProc := rule["process_name"]; hasProc {
		// The find_process removal (2026-08-31) forbids ANY process matcher
		// in the guard slot — a process-shaped guard is a regression even if
		// the port/outbound half looks right.
		return false
	}
	return sameStringList(rule["rule_set"], []string{DNSResolverRuleSetTag}) &&
		portIs53(rule["port"]) && ruleBypassesDirect(rule)
}

// anySliceContainsStr reports whether an []any (as emitted) contains s.
func anySliceContainsStr(v any, s string) bool {
	xs, ok := v.([]any)
	if !ok {
		return false
	}
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}

// ── invariants ─────────────────────────────────────────────────────────────

// B20: the DNS-plane head must open route.rules straight from Build —
// rules[0] hijacks queries addressed to the TUN's own subnet into dns-out
// (without it the storm guard black-holes the resolver's queries to the
// TUN's advertised DNS server), rules[1] is the storm guard.
func TestInvariant_TUNPeerDNSThenStormGuardOpenRules(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	rules := routeRules(t, out)
	if !isTUNPeerDNSRule(ruleMap(t, rules[0])) {
		t.Fatalf("route.rules[0] is not the TUN peer DNS hijack: %#v", rules[0])
	}
	if !isStormGuardRule(ruleMap(t, rules[1])) {
		t.Fatalf("route.rules[1] is not the DNS storm guard: %#v", rules[1])
	}
}

// B20: ensureDNSStormGuard runs inside applyOverrides. Even when the user's
// overrides prepend route rules, the peer-DNS hijack + storm guard pair must
// end up first — and in that order, because the guard matches svchost
// traffic to ANY destination including the TUN's own DNS. This is the exact
// path where a generator change can silently drop the head rules.
func TestInvariant_StormGuardPairSurvivesOverrides(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	base, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	ov := config.Overrides{
		ExtraRouteRules: []map[string]any{
			{"domain_suffix": []any{".example.com"}, "outbound": "direct"},
		},
	}
	merged, err := applyOverrides(base, ov, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	rules := routeRules(t, merged)
	if !isTUNPeerDNSRule(ruleMap(t, rules[0])) {
		t.Fatalf("after overrides, route.rules[0] is not the TUN peer DNS hijack: %#v", rules[0])
	}
	if !isStormGuardRule(ruleMap(t, rules[1])) {
		t.Fatalf("after overrides, route.rules[1] is not the storm guard: %#v", rules[1])
	}
	// The pair must not be duplicated further down after re-assertion.
	for i, r := range rules[2:] {
		m := ruleMap(t, r)
		if isTUNPeerDNSRule(m) || isStormGuardRule(m) {
			t.Fatalf("rules[%d] duplicates a DNS-plane head rule: %#v", i+2, m)
		}
	}
}

// find_process removal (2026-08-31): the generator must emit ZERO
// process_name matchers. In sing-box 1.11.15 one process rule anywhere makes
// EVERY new connection pay a full socket-table scan before rule evaluation
// (route/route.go:288 — the searcher is built once at Start and the lookup
// is unconditional), which was the amplifier of every measured CPU storm.
// User-authored process rules still pass through — this pins only that the
// GENERATOR adds none of its own, across every emission mode it controls.
func TestInvariant_NoGeneratedProcessRules(t *testing.T) {
	cases := map[string]func() *config.Config{
		"default": func() *config.Config {
			return managedCfg(map[string]config.ClientSpec{
				"karing":  {RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
				"ac-corp": tunnelClient("Cisco AnyConnect"),
			}, "p", []string{"karing", "ac-corp"})
		},
		"fail-closed": func() *config.Config {
			cfg := managedCfg(map[string]config.ClientSpec{
				"karing": {RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
			}, "p", []string{"karing"})
			cfg.Routing.OnClientDown = config.OnClientDownBlock
			return cfg
		},
		"doh-forced": func() *config.Config {
			cfg := managedCfg(map[string]config.ClientSpec{
				"karing": {RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
			}, "p", []string{"karing"})
			cfg.DNS.ForceSystemResolver = true
			return cfg
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := mk()
			base, err := Build(cfg, "p", nil)
			if err != nil {
				t.Fatal(err)
			}
			merged, err := applyOverrides(base, cfg.SingBox.Overrides, nil)
			if err != nil {
				t.Fatalf("applyOverrides: %v", err)
			}
			for i, r := range routeRules(t, merged) {
				if _, has := ruleMap(t, r)["process_name"]; has {
					t.Fatalf("route.rules[%d] carries process_name: %#v", i, r)
				}
			}
			if dns, _ := merged["dns"].(map[string]any); dns != nil {
				for i, r := range dnsRulesOf(t, merged) {
					if _, has := ruleMap(t, r)["process_name"]; has {
						t.Fatalf("dns.rules[%d] carries process_name: %#v", i, r)
					}
				}
			}
		})
	}
}

// B20 fix regression: a user patch that legitimately occupies index 0 must
// survive ensureDNSStormGuard — the old blanket “drop whatever sits first”
// heuristic silently ate any generator or user prepend.
func TestInvariant_UnrelatedFirstRuleSurvivesGuardReassert(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	base, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	ov := config.Overrides{
		Patches: []config.JSONPatchOp{
			{Op: "add", Path: "/route/rules/0", Value: map[string]any{
				"domain_suffix": []any{".patched.example"}, "outbound": "direct",
			}},
		},
	}
	merged, err := applyOverrides(base, ov, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	found := false
	for _, r := range routeRules(t, merged) {
		if anySliceContainsStr(ruleMap(t, r)["domain_suffix"], ".patched.example") {
			found = true
		}
	}
	if !found {
		t.Fatal("a user rule patched to index 0 was silently dropped by ensureDNSStormGuard")
	}
}

// Fail-closed reject escalation: block mode must emit the local rule-set and
// the terminal {rule_set, action: reject} rule as the LAST route rule, so an
// armed rule-set catches exactly the traffic that would have reached
// route.final. Pass mode must emit neither.
func TestInvariant_FailClosedDropRuleIsTerminal(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	cfg.Routing.OnClientDown = config.OnClientDownBlock
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	rules := routeRules(t, out)
	last := ruleMap(t, rules[len(rules)-1])
	if last["action"] != "reject" || !anySliceContainsStr(last["rule_set"], FailClosedRuleSetTag) {
		t.Fatalf("last route rule is not the fail-closed drop rule: %#v", last)
	}
	route := out["route"].(map[string]any)
	sets, ok := route["rule_set"].([]map[string]any)
	if !ok || len(sets) < 3 {
		t.Fatalf("route.rule_set missing or wrong: %#v", route["rule_set"])
	}
	tags := make([]string, 0, len(sets))
	for _, s := range sets {
		if s["type"] != "local" {
			t.Fatalf("route.rule_set entry is not local: %#v", s)
		}
		tags = append(tags, fmt.Sprint(s["tag"]))
	}
	// The dynamic resolver bypass always opens the list; the fail-closed pair
	// closes it in route-then-dns order.
	if tags[0] != DNSResolverRuleSetTag ||
		tags[len(tags)-2] != FailClosedRuleSetTag || tags[len(tags)-1] != FailClosedDNSRuleSetTag {
		t.Fatalf("route.rule_set tags = %v, want [%s ... %s %s]", tags, DNSResolverRuleSetTag, FailClosedRuleSetTag, FailClosedDNSRuleSetTag)
	}
	dnsRules := dnsRulesOf(t, out)
	lastDNS := ruleMap(t, dnsRules[len(dnsRules)-1])
	if lastDNS["action"] != "reject" || lastDNS["method"] != "drop" ||
		!anySliceContainsStr(lastDNS["rule_set"], FailClosedDNSRuleSetTag) {
		t.Fatalf("last dns rule is not the fail-closed DNS drop rule: %#v", lastDNS)
	}

	pass := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	outPass, err := Build(pass, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range routeRules(t, outPass) {
		if ruleMap(t, r)["action"] == "reject" {
			t.Fatalf("pass mode emitted a reject action rule: %#v", r)
		}
	}
	// Pass mode still declares the dynamic bypass rule-sets (they are part of
	// the DNS-plane head, not of fail-closed), but neither fail-closed set.
	if passSets, ok := outPass["route"].(map[string]any)["rule_set"].([]map[string]any); ok {
		for _, s := range passSets {
			tag := fmt.Sprint(s["tag"])
			if tag == FailClosedRuleSetTag || tag == FailClosedDNSRuleSetTag {
				t.Fatalf("pass mode emitted fail-closed rule-set entry: %#v", s)
			}
		}
	} else {
		t.Fatal("pass mode must still declare the dynamic bypass rule-sets")
	}
	for _, r := range dnsRulesOf(t, outPass) {
		if ruleMap(t, r)["action"] == "reject" {
			t.Fatalf("pass mode emitted a reject dns rule: %#v", r)
		}
	}
}

// dnsRulesOf extracts dns.rules regardless of the []map / []any shape the
// build-vs-patch roundtrip leaves behind.
func dnsRulesOf(t *testing.T, root map[string]any) []any {
	t.Helper()
	dns, _ := root["dns"].(map[string]any)
	if dns == nil {
		t.Fatal("dns block missing")
	}
	switch v := dns["rules"].(type) {
	case nil:
		return nil // pass mode legitimately emits no dns.rules
	case []any:
		return v
	case []map[string]any:
		out := make([]any, 0, len(v))
		for _, r := range v {
			out = append(out, r)
		}
		return out
	default:
		t.Fatalf("dns.rules wrong shape: %#v", dns["rules"])
		return nil
	}
}

// Regression (2026-08-30, caught on the live config): extra_route_rules
// append BEHIND Build's output, which used to leave user LAN-direct /
// process-bypass rules AFTER the fail-closed drop rule — an armed rule-set
// would have cut exactly the traffic those rules protect. The drop rule must
// end up last through applyOverrides.
func TestInvariant_FailClosedDropRuleStaysLastAfterOverrides(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	cfg.Routing.OnClientDown = config.OnClientDownBlock
	base, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	ov := config.Overrides{
		ExtraRouteRules: []map[string]any{
			{"ip_cidr": []any{"192.168.0.0/16"}, "outbound": "direct"},
		},
	}
	merged, err := applyOverrides(base, ov, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	rules := routeRules(t, merged)
	last := ruleMap(t, rules[len(rules)-1])
	if !isFailClosedDropRule(last) {
		t.Fatalf("last rule after overrides is not the fail-closed drop rule: %#v", last)
	}
	count := 0
	for _, r := range rules {
		if isFailClosedDropRule(ruleMap(t, r)) {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("fail-closed drop rule appears %d times, want exactly 1", count)
	}
}

// The DNS twin of the regression above: extra_dns_rules append behind
// Build's dns.rules, and a terminal DNS drop sitting before a user resolver
// rule would silence resolution that must survive an armed outage.
func TestInvariant_FailClosedDNSDropRuleStaysLastAfterOverrides(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	cfg.Routing.OnClientDown = config.OnClientDownBlock
	base, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	ov := config.Overrides{
		ExtraDNSRules: []map[string]any{
			{"domain_suffix": []any{".corp.example"}, "server": "corp"},
		},
	}
	merged, err := applyOverrides(base, ov, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	rules := dnsRulesOf(t, merged)
	last := ruleMap(t, rules[len(rules)-1])
	if !isFailClosedDNSDropRule(last) {
		t.Fatalf("last dns rule after overrides is not the fail-closed DNS drop rule: %#v", last)
	}
	count := 0
	foundUser := false
	for _, r := range rules {
		rule := ruleMap(t, r)
		if isFailClosedDNSDropRule(rule) {
			count++
		}
		if anySliceContainsStr(rule["domain_suffix"], ".corp.example") {
			foundUser = true
		}
	}
	if count != 1 {
		t.Fatalf("fail-closed DNS drop rule appears %d times, want exactly 1", count)
	}
	if !foundUser {
		t.Fatal("user extra dns rule vanished")
	}
}

// DefaultEgressClient must name the client backing route.final and stay ""
// for non-client egress — the orchestrator's rule-set arming keys off it.
func TestDefaultEgressClient(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	cfg.Routing.OnClientDown = config.OnClientDownBlock
	if got := DefaultEgressClient(cfg, "p"); got != "karing" {
		t.Fatalf("DefaultEgressClient = %q, want karing", got)
	}
	direct := managedCfg(nil, "p", nil)
	direct.Routing.Default = "direct"
	if got := DefaultEgressClient(direct, "p"); got != "" {
		t.Fatalf("DefaultEgressClient with direct default = %q, want empty", got)
	}
}

// B16-adjacent: TUN DNS (port 53 from tun-in) must be hijacked into sing-box,
// not leaked to the OS resolver. Format-agnostic via ruleHijacksDNS.
func TestInvariant_TUNDNSIsHijacked(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range routeRules(t, out) {
		m := ruleMap(t, r)
		if m["inbound"] == "tun-in" && portIs53(m["port"]) && ruleHijacksDNS(m) {
			found = true
		}
	}
	if !found {
		t.Fatal("no rule hijacks TUN DNS (inbound=tun-in, port 53) into sing-box")
	}
}

// B50.2: with force_system_resolver, known DoH/DoT endpoints must be rejected.
func TestInvariant_DoHRejectedWhenForced(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	cfg.DNS.ForceSystemResolver = true
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	rejected := false
	for _, r := range routeRules(t, out) {
		m := ruleMap(t, r)
		if ruleRejects(m) && anySliceContainsStr(m["domain_suffix"], "dns.google") {
			rejected = true
		}
	}
	if !rejected {
		t.Fatal("force_system_resolver did not produce a reject rule for dns.google")
	}
}

func TestInvariant_DoHNotBlockedByDefault(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range routeRules(t, out) {
		m := ruleMap(t, r)
		if ruleRejects(m) && anySliceContainsStr(m["domain_suffix"], "dns.google") {
			t.Fatal("DoH must be opt-in; default config rejects dns.google")
		}
	}
}

// Split-DNS: a dns.servers entry with a per-server via, and a dns.rule mapping
// a domain_suffix to that server, must both be present. Format-stable: this is
// about the dns block's servers/rules, not the route action model.
func TestInvariant_SplitDNSRoutesDomainToServer(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "p", []string{"ac-corp"})
	cfg.DNS = config.DNS{
		Servers: []config.DNSServer{
			{Tag: "corp", Address: "10.1.1.1", Detour: "via:ac-corp"},
		},
		Rules: []config.DNSRule{
			{DomainSuffix: []string{".corp.internal"}, Server: "corp"},
		},
	}
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	dns, ok := out["dns"].(map[string]any)
	if !ok {
		t.Fatalf("dns block missing: %#v", out["dns"])
	}
	servers, _ := dns["servers"].([]map[string]any)
	hasCorp := false
	for _, s := range servers {
		if s["tag"] == "corp" {
			hasCorp = true
		}
	}
	if !hasCorp {
		t.Fatalf("dns.servers missing the corp server: %#v", servers)
	}
	rules, _ := dns["rules"].([]map[string]any)
	mapped := false
	for _, r := range rules {
		if r["server"] == "corp" && anySliceContainsStr(r["domain_suffix"], ".corp.internal") {
			mapped = true
		}
	}
	if !mapped {
		t.Fatalf("no dns.rule maps .corp.internal -> corp server: %#v", rules)
	}
}

// TestInvariant_NoGoldenCarriesTypedDNSServer is the B102 guard, applied to
// every committed golden rather than to one code path. sing-box 1.11.15 — the
// pinned binary — refuses a config whose dns.servers entry carries the 1.12
// typed key: `dns.servers[0].type: json: unknown field "type"`, and it refuses
// it at decode time, so the watchdog does not start at all. Two emitters used
// to produce that shape (the default block and the bootstrap branch); this test
// does not care how many there are.
func TestInvariant_NoGoldenCarriesTypedDNSServer(t *testing.T) {
	goldens, err := filepath.Glob(filepath.Join("testdata", "*.golden.json"))
	if err != nil {
		t.Fatalf("glob testdata: %v", err)
	}
	if len(goldens) == 0 {
		t.Fatal("no goldens found — the invariant would pass vacuously")
	}
	for _, path := range goldens {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		var doc struct {
			DNS struct {
				Servers []map[string]any `json:"servers"`
			} `json:"dns"`
		}
		// Goldens are JSONC: RenderEffective prepends a "// generated" header.
		if err := json.Unmarshal(stripJSONCHeader(data), &doc); err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		for i, server := range doc.DNS.Servers {
			if _, typed := server["type"]; typed {
				t.Errorf("%s: dns.servers[%d] uses the 1.12 typed form %v; pinned sing-box 1.11.15 rejects it at decode", filepath.Base(path), i, server)
			}
			if _, addressed := server["address"]; !addressed {
				t.Errorf("%s: dns.servers[%d] = %v has no address; the legacy form needs one", filepath.Base(path), i, server)
			}
		}
	}
}

// stripJSONCHeader drops the leading // comment lines the renderer writes above
// the JSON body so encoding/json can read a golden.
func stripJSONCHeader(data []byte) []byte {
	if i := bytes.IndexByte(data, '{'); i > 0 {
		return data[i:]
	}
	return data
}

// A rule whose destination must leave from one specific exit has to outrank the
// learned client-endpoint bypass. The bypass is a heuristic: it absorbs whatever
// address a VPN client's process was seen talking to, and a proxy-type client
// carries ALL user traffic, so ordinary sites end up in it. Once an
// address was learned that way and, because the bypass sat above the user's
// rule, the site was dialled direct instead of through its pinned exit. The
// user's rule was correct and simply never ran.
//
// routing.rules are emitted before the bypass, so a rule_set match placed there
// is the fix; this test pins that ordering so a future refactor cannot quietly
// reintroduce the inversion.
func TestInvariant_UserRuleSetOutranksLearnedClientEndpointBypass(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing":  {RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "p", []string{"karing", "ac-corp"})
	cfg.Routing.Rules = []config.RouteRule{{
		Match:    config.RouteMatch{RuleSet: []string{"pinned-exit"}},
		Outbound: "direct",
	}}

	base, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := applyOverrides(base, cfg.SingBox.Overrides, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}

	bankIdx, bypassIdx := -1, -1
	for i, r := range routeRules(t, merged) {
		m := ruleMap(t, r)
		sets, _ := m["rule_set"].([]any)
		for _, s := range sets {
			switch s {
			case "pinned-exit":
				if bankIdx < 0 {
					bankIdx = i
				}
			case ClientEndpointRuleSetTag:
				if bypassIdx < 0 {
					bypassIdx = i
				}
			}
		}
	}

	if bankIdx < 0 {
		t.Fatal("user rule_set match was not emitted at all; routing.rules must forward rule_set")
	}
	if bypassIdx < 0 {
		t.Skip("learned client-endpoint bypass not emitted in this shape; ordering is moot")
	}
	if bankIdx > bypassIdx {
		t.Fatalf("user rule_set rule at index %d sits BELOW the learned bypass at %d: "+
			"a learned address would win over an explicit must-use-this-exit rule", bankIdx, bypassIdx)
	}
}

// The counterpart of the test above, kept so the reason for moving the rule is
// visible in code rather than in a commit message: the SAME rule expressed in
// overrides.extra_route_rules lands BELOW the learned bypass, because user
// overrides are appended after the trampoline slot. This is not a bug in the
// override mechanism -- it is why a "must leave from this exit" rule belongs in
// routing.rules.
func TestInvariant_ExtraRouteRuleSetLandsBelowLearnedBypass(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing":  {RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "p", []string{"karing", "ac-corp"})
	cfg.SingBox.Overrides.ExtraRouteRules = []map[string]any{
		{"rule_set": []any{"pinned-exit"}, "outbound": "direct"},
	}

	base, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := applyOverrides(base, cfg.SingBox.Overrides, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}

	bankIdx, bypassIdx := -1, -1
	for i, r := range routeRules(t, merged) {
		m := ruleMap(t, r)
		sets, _ := m["rule_set"].([]any)
		for _, s := range sets {
			switch s {
			case "pinned-exit":
				if bankIdx < 0 {
					bankIdx = i
				}
			case ClientEndpointRuleSetTag:
				if bypassIdx < 0 {
					bypassIdx = i
				}
			}
		}
	}
	if bankIdx < 0 || bypassIdx < 0 {
		t.Skip("shape does not emit both rules; nothing to compare")
	}
	if bankIdx < bypassIdx {
		t.Fatalf("extra_route_rules entry at %d now outranks the learned bypass at %d -- "+
			"if the emission order changed on purpose, update the routing docs and the sibling test", bankIdx, bypassIdx)
	}
}
