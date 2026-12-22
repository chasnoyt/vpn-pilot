package bootstrapdiag

import (
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/vpnconfig"
)

func TestAnalyze_CoversOpenVPNFromExtraRouteRules(t *testing.T) {
	cfg := testConfig()
	cfg.Clients["openvpn"] = config.ClientSpec{Kind: config.KindOpenVPN}
	cfg.Profiles["corp"] = []string{"openvpn"}
	cfg.SingBox.Overrides.ExtraRouteRules = []map[string]any{{
		"ip_cidr":  []any{"203.0.113.35/32"},
		"outbound": "direct",
	}}

	got := Analyze(cfg, "corp", []vpnconfig.Profile{{
		Type:    "openvpn",
		Path:    "corp.ovpn",
		Remotes: []vpnconfig.Endpoint{{Host: "203.0.113.35", Port: "18950"}},
	}})

	if len(got) != 1 {
		t.Fatalf("Analyze returned %d endpoint(s), want 1: %#v", len(got), got)
	}
	if !got[0].Covered {
		t.Fatalf("endpoint should be covered by extra_route_rules: %#v", got[0])
	}
}

func TestAnalyze_AnyConnectFiltersDisplayNameAndFindsHostAddress(t *testing.T) {
	cfg := testConfig()
	cfg.Clients["ac-corp"] = config.ClientSpec{Kind: config.KindCisco}
	cfg.Profiles["corp"] = []string{"ac-corp"}

	got := Analyze(cfg, "corp", []vpnconfig.Profile{{
		Type:  "anyconnect",
		Path:  "AC_PROFILE.xml",
		Hosts: []string{"Corp Display", "vpn.corp.example"},
	}})

	if len(got) != 1 {
		t.Fatalf("Analyze returned %d endpoint(s), want 1: %#v", len(got), got)
	}
	if got[0].Type != "anyconnect" || got[0].Host != "vpn.corp.example" || got[0].Client != "ac-corp" {
		t.Fatalf("unexpected endpoint: %#v", got[0])
	}
	if got[0].Covered {
		t.Fatalf("endpoint should not be covered without a direct rule: %#v", got[0])
	}
}

func TestCovered_AcceptsExplicitNonDirectPolicy(t *testing.T) {
	cfg := testConfig()
	cfg.Routing.Rules = []config.RouteRule{{
		Match:    config.RouteMatch{DomainSuffix: []string{"vpn.corp.example.com"}},
		Outbound: "via:karing",
	}}

	if !Covered(cfg, "vpn.corp.example.com") {
		t.Fatal("Covered should respect explicit non-direct route policy")
	}
	if DirectCovered(cfg, "vpn.corp.example.com") {
		t.Fatal("DirectCovered should remain direct-only for doctor warnings")
	}
}

func testConfig() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
		Clients: map[string]config.ClientSpec{},
		Profiles: map[string][]string{
			"corp": {},
		},
		DefaultProfile: "corp",
	}
}
