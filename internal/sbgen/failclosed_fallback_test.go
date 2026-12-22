package sbgen

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
)

// fallbackCfg extends failClosedCfg: block mode, an extra outbound to fall
// back to, a corp resolver behind the tunnel client with one split-DNS rule,
// and the tunnel client's on_down pointing at the extra outbound + the
// public resolver.
func fallbackCfg() *config.Config {
	cfg := failClosedCfg()
	cfg.Routing.OnClientDown = config.OnClientDownBlock
	cfg.SingBox.Overrides.ExtraOutbounds = []map[string]any{{"type": "direct", "tag": "ru-exit"}}
	cfg.DNS.Servers = append(cfg.DNS.Servers,
		config.DNSServer{Tag: "corp", Address: "192.0.2.52", Detour: "via:ovpn"},
		config.DNSServer{Tag: "corp2", Address: "192.0.2.53", Detour: "via:ovpn"},
	)
	cfg.DNS.Rules = []config.DNSRule{
		{DomainSuffix: []string{".corp.example", ".lab.example"}, Server: "corp"},
		{DomainSuffix: []string{".lab.example", ".dev.example"}, Server: "corp2"},
		{DomainSuffix: []string{".elsewhere.example"}, Server: "public"},
	}
	ovpn := cfg.Clients["ovpn"]
	ovpn.OnDown = config.ClientOnDown{Outbound: "tag:ru-exit", DNS: "public"}
	cfg.Clients["ovpn"] = ovpn
	return cfg
}

// The fallback becomes a third selector member; the client stays default,
// and clients without on_down keep the two-member shape.
func TestBuild_FailClosedFallbackIsAThirdSelectorMember(t *testing.T) {
	cfg := fallbackCfg()
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	sel := outboundByTag(t, out, FailClosedSelectorTag("ovpn"))
	if !sameAnyStrings(sel["outbounds"], []string{"ovpn", "block", "ru-exit"}) {
		t.Errorf("ovpn selector members = %#v, want [ovpn block ru-exit]", sel["outbounds"])
	}
	if sel["default"] != "ovpn" {
		t.Errorf("ovpn selector default = %v, want ovpn (transparent until the guard flips)", sel["default"])
	}
	other := outboundByTag(t, out, FailClosedSelectorTag("karing"))
	if !sameAnyStrings(other["outbounds"], []string{"karing", "block"}) {
		t.Errorf("karing selector members = %#v, want [karing block]", other["outbounds"])
	}
	if got := FailClosedDownMember(cfg, "ovpn"); got != "ru-exit" {
		t.Errorf("FailClosedDownMember(ovpn) = %q, want ru-exit", got)
	}
	if got := FailClosedDownMember(cfg, "karing"); got != "block" {
		t.Errorf("FailClosedDownMember(karing) = %q, want block", got)
	}
}

// A fallback onto another client resolves to that client's own guard, so a
// dead fallback still fails closed instead of dialling a second dead underlay.
func TestBuild_FailClosedFallbackViaClientUsesItsSelector(t *testing.T) {
	cfg := fallbackCfg()
	ovpn := cfg.Clients["ovpn"]
	ovpn.OnDown = config.ClientOnDown{Outbound: "via:karing", DNS: "public"}
	cfg.Clients["ovpn"] = ovpn
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	sel := outboundByTag(t, out, FailClosedSelectorTag("ovpn"))
	if !sameAnyStrings(sel["outbounds"], []string{"ovpn", "block", FailClosedSelectorTag("karing")}) {
		t.Errorf("members = %#v, want [ovpn block %s]", sel["outbounds"], FailClosedSelectorTag("karing"))
	}
	if got := FailClosedDownMember(cfg, "ovpn"); got != FailClosedSelectorTag("karing") {
		t.Errorf("FailClosedDownMember(ovpn) = %q, want %s", got, FailClosedSelectorTag("karing"))
	}
}

// on_down.dns emits the per-client fallback rule-set (declared before the
// fail-closed pair so the pair stays terminal) and a {rule_set, server} dns
// rule at the very head of dns.rules, ahead of the user rule it must outrank.
func TestBuild_FailClosedDNSFallbackRuleSetAndRule(t *testing.T) {
	cfg := fallbackCfg()
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	tag := FailClosedDNSFallbackRuleSetTag("ovpn")
	sets := out["route"].(map[string]any)["rule_set"].([]map[string]any)
	tags := make([]string, 0, len(sets))
	var entry map[string]any
	for _, s := range sets {
		tags = append(tags, s["tag"].(string))
		if s["tag"] == tag {
			entry = s
		}
	}
	if entry == nil {
		t.Fatalf("route.rule_set lacks %s: %v", tag, tags)
	}
	if entry["type"] != "local" || entry["format"] != "source" || entry["path"] != FailClosedDNSFallbackRuleSetPath(cfg, "ovpn") {
		t.Errorf("rule-set entry = %#v", entry)
	}
	if tags[len(tags)-2] != FailClosedRuleSetTag || tags[len(tags)-1] != FailClosedDNSRuleSetTag {
		t.Errorf("fail-closed pair must stay terminal in route.rule_set: %v", tags)
	}
	dnsRules := dnsRulesOf(t, out)
	head := ruleMap(t, dnsRules[0])
	if !anySliceContainsStr(head["rule_set"], tag) || head["server"] != "public" {
		t.Errorf("dns.rules[0] = %#v, want {rule_set:[%s] server:public}", head, tag)
	}
	// Fallback answers must stay out of the shared cache (it is keyed by the
	// question and read before dns.rules — a cached fallback NXDOMAIN would
	// outlive the disarm) and carry a short TTL for the OS resolver behind us.
	if head["disable_cache"] != true {
		t.Errorf("fallback dns rule must disable the cache: %#v", head)
	}
	if head["rewrite_ttl"] != FailClosedDNSFallbackTTL {
		t.Errorf("fallback dns rule rewrite_ttl = %#v, want %d", head["rewrite_ttl"], FailClosedDNSFallbackTTL)
	}
	last := ruleMap(t, dnsRules[len(dnsRules)-1])
	if last["action"] != "reject" {
		t.Errorf("dns drop rule must stay last: %#v", last)
	}
	// The user's corp rule survives behind the fallback rule.
	var sawCorp bool
	for _, r := range dnsRules[1:] {
		if ruleMap(t, r)["server"] == "corp" {
			sawCorp = true
		}
	}
	if !sawCorp {
		t.Error("user dns rule bound to the corp server vanished")
	}
}

// The armed body captures every suffix the user bound to servers reached via
// the client — across all such servers, de-duplicated, sorted — and nothing
// bound elsewhere; the disarmed body matches nothing.
func TestFailClosedDNSFallbackBodies(t *testing.T) {
	cfg := fallbackCfg()
	got := FailClosedDNSFallbackSuffixes(cfg, "ovpn")
	want := []string{".corp.example", ".dev.example", ".lab.example"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("suffixes = %v, want %v", got, want)
	}
	armed := string(FailClosedDNSFallbackRuleSetArmed(cfg, "ovpn"))
	if !strings.Contains(armed, `"domain_suffix": [".corp.example", ".dev.example", ".lab.example"]`) {
		t.Errorf("armed body = %q", armed)
	}
	if strings.Contains(armed, ".elsewhere.example") {
		t.Errorf("armed body captured a suffix bound to another server: %q", armed)
	}
	if string(FailClosedDNSFallbackRuleSetDisarmed) != string(FailClosedDNSRuleSetDisarmed) {
		t.Error("disarmed bodies must be byte-identical across the fail-closed sets")
	}
	// The public resolver rides karing, so its one suffix belongs to karing's
	// set — and to nobody else's.
	if got := FailClosedDNSFallbackSuffixes(cfg, "karing"); strings.Join(got, ",") != ".elsewhere.example" {
		t.Errorf("karing suffixes = %v, want [.elsewhere.example]", got)
	}
	if got := FailClosedDNSFallbackSuffixes(cfg, "ghost"); len(got) != 0 {
		t.Errorf("unknown client must capture nothing, got %v", got)
	}
	if string(FailClosedDNSFallbackRuleSetArmed(cfg, "ghost")) != string(FailClosedDNSFallbackRuleSetDisarmed) {
		t.Error("a client with nothing to capture arms to the disarmed body")
	}
	if clients := FailClosedDNSFallbackClients(cfg); len(clients) != 1 || clients[0] != "ovpn" {
		t.Errorf("FailClosedDNSFallbackClients = %v, want [ovpn]", clients)
	}
}

// Pass mode emits none of it: no third member, no fallback rule-set, no head
// dns rule — existing installs stay byte-identical.
func TestBuild_PassModeEmitsNoFallback(t *testing.T) {
	cfg := fallbackCfg()
	cfg.Routing.OnClientDown = config.OnClientDownPass
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if FailClosedDNSFallbackClients(cfg) != nil {
		t.Error("pass mode must report no fallback clients")
	}
	for _, s := range out["route"].(map[string]any)["rule_set"].([]map[string]any) {
		if strings.HasPrefix(s["tag"].(string), FailClosedDNSFallbackRuleSetPrefix) {
			t.Errorf("pass mode emitted a fallback rule-set: %#v", s)
		}
	}
	for _, r := range dnsRulesOf(t, out) {
		if anySliceContainsStr(ruleMap(t, r)["rule_set"], FailClosedDNSFallbackRuleSetTag("ovpn")) {
			t.Errorf("pass mode emitted the fallback dns rule: %#v", r)
		}
	}
	if got := FailClosedDownMember(cfg, "ovpn"); got != "block" {
		t.Errorf("pass mode FailClosedDownMember = %q, want block (no selector to flip anyway)", got)
	}
}

// Render seeds the fallback file disarmed (sing-box refuses to start on a
// missing local rule-set) and leaves an existing one alone.
func TestEnsureRuleSetFiles_SeedsDNSFallbackDisarmed(t *testing.T) {
	cfg := fallbackCfg()
	dir := t.TempDir()
	cfg.SingBox.EffectivePath = filepath.Join(dir, "out.json")
	if err := ensureFailClosedRuleSetFile(cfg); err != nil {
		t.Fatalf("ensureFailClosedRuleSetFile: %v", err)
	}
	path := FailClosedDNSFallbackRuleSetPath(cfg, "ovpn")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("fallback file not seeded: %v", err)
	}
	if string(b) != string(FailClosedDNSFallbackRuleSetDisarmed) {
		t.Errorf("seeded body = %q, want disarmed", b)
	}
	armed := FailClosedDNSFallbackRuleSetArmed(cfg, "ovpn")
	if err := os.WriteFile(path, armed, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureFailClosedRuleSetFile(cfg); err != nil {
		t.Fatalf("ensureFailClosedRuleSetFile (second run): %v", err)
	}
	b, _ = os.ReadFile(path)
	if string(b) != string(armed) {
		t.Error("an existing (armed) fallback file must survive a regen")
	}
}
