package ui

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
)

func enabledBridge() *config.Config {
	return &config.Config{EgressBridge: config.EgressBridge{
		Enabled: true, Listen: "127.0.0.1:18080", Upstream: "127.0.0.1:18082",
	}}
}

func TestManagedEgressConsumers_BridgeRidesWhenListening(t *testing.T) {
	cs := managedEgressConsumers(enabledBridge(), "", []discover.Port{{Port: 18080, ProcessName: "watchdog"}}, nil)
	if len(cs) != 1 || cs[0].name != "egress bridge" || cs[0].ride != rideOK {
		t.Fatalf("want one egress-bridge row rideOK, got %+v", cs)
	}
}

func TestManagedEgressConsumers_BridgeDownWhenNotListening(t *testing.T) {
	cs := managedEgressConsumers(enabledBridge(), "", nil, nil)
	if len(cs) != 1 || cs[0].ride != rideWarn {
		t.Fatalf("want bridge rideWarn (listener down), got %+v", cs)
	}
}

func TestManagedEgressConsumers_WSLBypassFromFinding(t *testing.T) {
	cs := managedEgressConsumers(nil, "", nil, []events.ConfigFinding{{Field: "wsl.egress", Message: "WSL2 network active"}})
	if len(cs) != 1 || cs[0].name != "WSL2" || cs[0].ride != rideBypass {
		t.Fatalf("want one WSL2 row rideBypass, got %+v", cs)
	}
}

func TestManagedEgressConsumers_BothAndEmptyStates(t *testing.T) {
	both := managedEgressConsumers(enabledBridge(), "", []discover.Port{{Port: 18080}}, []events.ConfigFinding{{Field: "wsl.egress"}})
	if len(both) != 2 {
		t.Fatalf("bridge + WSL -> 2 rows, got %d: %+v", len(both), both)
	}
	if got := managedEgressConsumers(nil, "", nil, nil); len(got) != 0 {
		t.Errorf("nothing configured -> empty, got %+v", got)
	}
	if got := managedEgressConsumers(&config.Config{}, "", nil, nil); len(got) != 0 {
		t.Errorf("disabled bridge -> empty, got %+v", got)
	}
}

// bypassSurfaceConfig is an auto-mode config exercising all three configured
// bypass channels: TUN route excludes, admin bypass hosts (bare IP -> /32),
// and the learned client-endpoint bypass. IPs are RFC 5737 documentation
// addresses.
//
// The learned bypass covers TUNNEL clients only (2026-09-15): a proxy client
// is the pilot's upstream, so every site the machine visits shows up on its
// sockets and would be learned as a direct-egress rule. The karing entry stays
// in the config precisely so the panel is exercised against a mixed profile and
// proves the proxy client contributes no bypass row.
func bypassSurfaceConfig() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			ConfigMode:             config.SingBoxConfigModeAuto,
			TUNRouteExcludeAddress: []string{"198.51.100.0/24"},
			AdminBypassHosts:       []string{"203.0.113.7"},
		},
		DefaultProfile: "main",
		Profiles:       map[string][]string{"main": {"karing", "ac-corp"}},
		Clients: map[string]config.ClientSpec{
			"karing":  {RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
			"ac-corp": {RunBy: config.RunByUser, Type: config.TypeTunnel, Kind: config.KindCisco, Adapter: "Cisco AnyConnect"},
		},
	}
}

func TestManagedEgressConsumers_ConfiguredBypassRows(t *testing.T) {
	cs := managedEgressConsumers(bypassSurfaceConfig(), "", nil, nil)
	if len(cs) != 3 {
		t.Fatalf("want 3 bypass rows (route excludes, admin bypass, client bypass), got %d: %+v", len(cs), cs)
	}
	byName := map[string]managedConsumer{}
	for _, c := range cs {
		if c.ride != rideBypass {
			t.Errorf("row %q: want rideBypass, got %v", c.name, c.ride)
		}
		byName[c.name] = c
	}
	if c, ok := byName["route excludes"]; !ok || !strings.Contains(c.detail, "198.51.100.0/24") || !strings.Contains(c.note, "tun_route_exclude_address") {
		t.Errorf("route excludes row wrong: %+v", c)
	}
	// Bare IP must surface normalized to /32 — same shape the generator emits.
	if c, ok := byName["admin bypass"]; !ok || !strings.Contains(c.detail, "203.0.113.7/32") || !strings.Contains(c.note, "admin_bypass_hosts") {
		t.Errorf("admin bypass row wrong: %+v", c)
	}
	// Process list must match sbgen's scanner catalog (AutoBypassProcessNames):
	// the tunnel client's executables, and never the proxy underlay's.
	c, ok := byName["client bypass"]
	if !ok || !strings.Contains(c.detail, "vpnagent.exe") || !strings.Contains(c.note, "auto_process_bypass") {
		t.Errorf("client bypass row wrong: %+v", c)
	}
	if strings.Contains(strings.ToLower(c.detail), "karing") {
		t.Errorf("client bypass row lists the proxy underlay, which would learn every visited site: %+v", c)
	}
}

func TestManagedEgressConsumers_ManualModeHidesConfiguredBypasses(t *testing.T) {
	cfg := bypassSurfaceConfig()
	cfg.SingBox.ConfigMode = config.SingBoxConfigModeManual
	if cs := managedEgressConsumers(cfg, "", nil, nil); len(cs) != 0 {
		t.Errorf("manual mode: generator never runs, bypass rows must be hidden, got %+v", cs)
	}
}

func TestManagedEgressConsumers_ClientBypassRespectsOptOutAndGenericKind(t *testing.T) {
	off := false
	optOut := bypassSurfaceConfig()
	optOut.Routing.AutoProcessBypass = &off
	for _, c := range managedEgressConsumers(optOut, "", nil, nil) {
		if c.name == "client bypass" {
			t.Errorf("auto_process_bypass: false -> no client bypass row, got %+v", c)
		}
	}

	// Only the unknown-kind client remains: the tunnel client of the shared
	// fixture would legitimately contribute a row and hide what this asserts.
	generic := bypassSurfaceConfig()
	generic.Clients = map[string]config.ClientSpec{
		"karing": {RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindGeneric, Port: 47821},
	}
	generic.Profiles["main"] = []string{"karing"}
	for _, c := range managedEgressConsumers(generic, "", nil, nil) {
		if c.name == "client bypass" {
			t.Errorf("kind generic has no known executables -> no client bypass row, got %+v", c)
		}
	}
}

func TestRenderManagedEgress_EmptyIsBlank(t *testing.T) {
	if s := (model{}).renderManagedEgress(120); s != "" {
		t.Errorf("nothing to show -> blank panel, got %q", s)
	}
}
