package sbgen

import (
	"testing"

	"singbox-watchdog/internal/config"
)

// failClosedCfg is the shared fixture: one proxy client, one tunnel client,
// with every reference shape the generator knows — route.final, an ordered
// rule, and a DNS detour.
func failClosedCfg() *config.Config {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": proxyClient(3067),
		"ovpn":   tunnelClient("OpenVPN TAP-Windows6"),
	}, "p", []string{"karing", "ovpn"})
	cfg.Routing = config.Routing{
		Default: "via:karing",
		Rules: []config.RouteRule{
			{Match: config.RouteMatch{DomainSuffix: []string{".corp.example"}}, Outbound: "via:ovpn"},
			{Match: config.RouteMatch{DomainSuffix: []string{".direct.example"}}, Outbound: "direct"},
		},
	}
	cfg.DNS = config.DNS{
		Servers: []config.DNSServer{
			{Tag: "public", Address: "https://1.1.1.1/dns-query", Detour: "via:karing"},
		},
	}
	return cfg
}

// findOutboundByTag is the absence-tolerant sibling of outboundByTag (which
// fails the test when the tag is missing): pass mode asserts selectors are NOT
// emitted, and "not found" is the expected answer there.
func findOutboundByTag(t *testing.T, out map[string]any, tag string) map[string]any {
	t.Helper()
	obs, ok := out["outbounds"].([]map[string]any)
	if !ok {
		t.Fatalf("outbounds missing or wrong type: %#v", out["outbounds"])
	}
	for _, ob := range obs {
		if ob["tag"] == tag {
			return ob
		}
	}
	return nil
}

// Fail-closed mode wraps every client in its own selector and rewrites every
// reference — route.final, ordered rules and DNS detours alike — to point at
// the wrapper instead of the client. The client outbounds themselves stay
// exactly as they were: the selector picks between the client and `block`,
// it does not replace the client.
func TestBuild_FailClosedWrapsEveryClientReference(t *testing.T) {
	cfg := failClosedCfg()
	cfg.Routing.OnClientDown = config.OnClientDownBlock

	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	for _, client := range []string{"karing", "ovpn"} {
		sel := outboundByTag(t, out, FailClosedSelectorTag(client))
		if sel["type"] != "selector" {
			t.Errorf("%s: type = %v, want selector", FailClosedSelectorTag(client), sel["type"])
		}
		if !sameAnyStrings(sel["outbounds"], []string{client, "block"}) {
			t.Errorf("%s: members = %#v, want [%s block]", FailClosedSelectorTag(client), sel["outbounds"], client)
		}
		// Default is the client, so a fresh sing-box starts transparent and only
		// the supervisor's guard can cut traffic.
		if sel["default"] != client {
			t.Errorf("%s: default = %v, want %s", FailClosedSelectorTag(client), sel["default"], client)
		}
		if sel["interrupt_exist_connections"] != true {
			t.Errorf("%s: interrupt_exist_connections = %v, want true (a flip must reach live flows)",
				FailClosedSelectorTag(client), sel["interrupt_exist_connections"])
		}
		if findOutboundByTag(t, out, client) == nil {
			t.Errorf("client outbound %q must survive under the selector", client)
		}
	}

	route, _ := out["route"].(map[string]any)
	if route["final"] != FailClosedSelectorTag("karing") {
		t.Errorf("route.final = %v, want %s", route["final"], FailClosedSelectorTag("karing"))
	}

	rules := routeRules(t, out)
	var sawGuarded, sawDirect bool
	for _, r := range rules {
		rule, _ := r.(map[string]any)
		switch rule["outbound"] {
		case FailClosedSelectorTag("ovpn"):
			sawGuarded = true
		case "direct":
			sawDirect = true
		case "ovpn", "karing":
			t.Errorf("rule still references the raw client tag: %#v", rule)
		}
	}
	if !sawGuarded {
		t.Error("no route rule resolved via:ovpn to its fail-closed selector")
	}
	if !sawDirect {
		t.Error("direct rules must stay direct — only client references are guarded")
	}

	dns, _ := out["dns"].(map[string]any)
	servers, _ := dns["servers"].([]map[string]any)
	if len(servers) == 0 {
		t.Fatalf("dns.servers missing: %#v", out["dns"])
	}
	if servers[0]["detour"] != FailClosedSelectorTag("karing") {
		t.Errorf("dns detour = %v, want %s", servers[0]["detour"], FailClosedSelectorTag("karing"))
	}
}

// Default (`pass`) mode is the historical shape: no selectors, references stay
// on the client tags. This is what keeps existing installs byte-identical.
func TestBuild_PassModeEmitsNoFailClosedSelectors(t *testing.T) {
	cfg := failClosedCfg()
	cfg.Routing.OnClientDown = config.OnClientDownPass

	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	for _, client := range []string{"karing", "ovpn"} {
		if sel := findOutboundByTag(t, out, FailClosedSelectorTag(client)); sel != nil {
			t.Errorf("pass mode must not emit %s", FailClosedSelectorTag(client))
		}
	}
	route, _ := out["route"].(map[string]any)
	if route["final"] != "karing" {
		t.Errorf("route.final = %v, want karing", route["final"])
	}
}

// Hot profile switching and fail-closed compose: the egress selector picks
// between the per-client guards, never between raw clients — otherwise a
// profile switch would route around the guard.
func TestBuild_FailClosedComposesWithHotSwitch(t *testing.T) {
	cfg := hotCfg()
	cfg.Routing.OnClientDown = config.OnClientDownBlock

	out, err := Build(cfg, "work", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	sel := outboundByTag(t, out, EgressSelectorTag)
	members, _ := sel["outbounds"].([]any)
	for _, m := range members {
		if _, isClient := cfg.Clients[m.(string)]; isClient {
			t.Errorf("pilot-egress member %q is a raw client — must be its fail-closed selector", m)
		}
	}
	desired, err := DesiredEgress(cfg, "work")
	if err != nil {
		t.Fatalf("DesiredEgress: %v", err)
	}
	found := false
	for _, m := range members {
		if m == desired {
			found = true
		}
	}
	if !found {
		t.Errorf("DesiredEgress = %q is not a pilot-egress member %#v — the guard would fight the switch", desired, members)
	}
}

// A client named like a selector would silently shadow it. Fail loudly at
// generation time, the same way the pilot-egress tag collision does.
func TestBuild_FailClosedRejectsClientNameCollision(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing":           proxyClient(3067),
		"pilot-via-karing": proxyClient(3068),
	}, "p", []string{"karing", "pilot-via-karing"})
	cfg.Routing = config.Routing{Default: "via:karing", OnClientDown: config.OnClientDownBlock}

	if _, err := Build(cfg, "p", nil); err == nil {
		t.Fatal("expected a collision error for a client named like a fail-closed selector")
	}
}

func TestIsPilotSelectorTag(t *testing.T) {
	for _, tag := range []string{EgressSelectorTag, FailClosedSelectorTag("karing")} {
		if !IsPilotSelectorTag(tag) {
			t.Errorf("%q must be recognised as a supervisor-owned selector", tag)
		}
	}
	for _, tag := range []string{"karing", "direct", "block", "dns-out", ""} {
		if IsPilotSelectorTag(tag) {
			t.Errorf("%q is not a supervisor-owned selector", tag)
		}
	}
}
