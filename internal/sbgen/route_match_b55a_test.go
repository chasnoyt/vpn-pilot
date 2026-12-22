package sbgen

import (
	"reflect"
	"testing"

	"singbox-watchdog/internal/config"
)

// findUserRouteRule returns the route.rules entry whose outbound matches the
// requested tag. We grab the user-emitted rule (not the auto-bootstrap or
// access-group preludes) by tag rather than index so the helper is robust
// against future prelude reordering.
func findUserRouteRule(t *testing.T, out map[string]any, outboundTag string) map[string]any {
	t.Helper()
	rules, _ := out["route"].(map[string]any)["rules"].([]map[string]any)
	for _, r := range rules {
		if r["outbound"] == outboundTag {
			return r
		}
	}
	t.Fatalf("no route.rules entry with outbound=%q in %#v", outboundTag, rules)
	return nil
}

func TestBuild_RouteMatch_NetworkPortPortRange(t *testing.T) {
	// Exercise the three B55a matchers together on a single rule plus a
	// second rule that uses only `network`, to prove independent emit.
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: config.DefaultTUNInterface,
		},
		Routing: config.Routing{
			Default: "direct",
			Rules: []config.RouteRule{
				{
					Outbound: "block",
					Match: config.RouteMatch{
						DomainSuffix: []string{"dns.google", "cloudflare-dns.com"},
						Port:         []int{443},
					},
				},
				{
					Outbound: "block",
					Match: config.RouteMatch{
						Network:   []string{"udp"},
						PortRange: []string{"49152:65535"},
					},
				},
				{
					Outbound: "direct",
					Match: config.RouteMatch{
						Port: []int{25, 587},
					},
				},
			},
		},
	}

	got, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rules := got["route"].(map[string]any)["rules"].([]map[string]any)

	// Locate the three rules by order — they preserve user order at the tail
	// of route.rules (after bootstrap + access-group prelude, neither active
	// here).
	var dohRule, quicRule, smtpRule map[string]any
	for _, r := range rules {
		switch {
		case stringSliceContains(r["domain_suffix"], "dns.google"):
			dohRule = r
		case sameAnyStrings(r["network"], []string{"udp"}):
			quicRule = r
		case sameAnyInts(r["port"], []int{25, 587}):
			smtpRule = r
		}
	}
	if dohRule == nil {
		t.Fatal("DoH rule not found")
	}
	if !sameAnyInts(dohRule["port"], []int{443}) {
		t.Errorf("DoH rule port = %#v, want [443]", dohRule["port"])
	}
	if _, has := dohRule["network"]; has {
		t.Error("DoH rule must not emit network when unset")
	}
	if _, has := dohRule["port_range"]; has {
		t.Error("DoH rule must not emit port_range when unset")
	}

	if quicRule == nil {
		t.Fatal("QUIC rule not found")
	}
	if !sameAnyStrings(quicRule["port_range"], []string{"49152:65535"}) {
		t.Errorf("QUIC rule port_range = %#v, want [49152:65535]", quicRule["port_range"])
	}
	if _, has := quicRule["port"]; has {
		t.Error("QUIC rule must not emit port when unset")
	}

	if smtpRule == nil {
		t.Fatal("SMTP rule not found")
	}
	if _, has := smtpRule["network"]; has {
		t.Error("SMTP rule must not emit network when unset")
	}
}

func TestBuild_RouteMatch_EmptyFieldsAreOmitted(t *testing.T) {
	// A rule with only a legacy matcher (domain_suffix) must NOT emit empty
	// network/port/port_range keys — that would regress every existing
	// golden and would surface as confusing diff output for downstream
	// consumers (sing-box itself accepts empty arrays, but golden noise is
	// unwanted).
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: config.DefaultTUNInterface,
		},
		Routing: config.Routing{
			Default: "direct",
			Rules: []config.RouteRule{
				{Outbound: "direct", Match: config.RouteMatch{DomainSuffix: []string{"example.com"}}},
			},
		},
	}
	got, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rule := findUserRouteRule(t, got, "direct")
	// Find the user rule (it carries domain_suffix=example.com — the prelude
	// rules never include that domain).
	if !stringSliceContains(rule["domain_suffix"], "example.com") {
		// Try the other prelude rule via deeper search.
		rules := got["route"].(map[string]any)["rules"].([]map[string]any)
		for _, r := range rules {
			if stringSliceContains(r["domain_suffix"], "example.com") {
				rule = r
				break
			}
		}
	}
	for _, key := range []string{"network", "port", "port_range"} {
		if _, has := rule[key]; has {
			t.Errorf("rule unexpectedly emitted %q when unset: %#v", key, rule[key])
		}
	}
}

// ----- tiny local helpers (kept private; build_test.go has sameAnyStrings) ---

func sameAnyInts(got any, want []int) bool {
	arr, ok := got.([]any)
	if !ok || len(arr) != len(want) {
		return false
	}
	gotInts := make([]int, len(arr))
	for i, v := range arr {
		n, ok := v.(int)
		if !ok {
			return false
		}
		gotInts[i] = n
	}
	return reflect.DeepEqual(gotInts, want)
}

func stringSliceContains(got any, want string) bool {
	arr, ok := got.([]any)
	if !ok {
		return false
	}
	for _, v := range arr {
		if s, ok := v.(string); ok && s == want {
			return true
		}
	}
	return false
}
