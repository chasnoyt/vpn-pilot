package routediag

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

func tunnelCaptureFixture(prefix string) (*config.Config, Snapshot, Route) {
	cfg := &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "singbox-master-tun"},
		Clients: map[string]config.ClientSpec{
			"ac-corp": {Type: config.TypeTunnel, Adapter: "Ethernet 2"},
		},
	}
	best := Route{DestinationPrefix: prefix, InterfaceAlias: "Ethernet 2", RouteMetric: 1, InterfaceMetric: 1}
	snap := Snapshot{
		DefaultRoutes: []Route{best},
		Adapters: []discover.Adapter{
			{Name: "Ethernet 2", Up: true, Kind: discover.KindAnyConnect},
		},
	}
	return cfg, snap, best
}

// IPv6 capture with a v4-only Pilot TUN: "restart to re-install" is a dead end
// (Pilot never installs IPv6 routes). The finding must state the practical
// consequence — traffic bypasses Pilot policy — and actions that change it.
func TestAnalyzeDefaultRouteOwner_IPv6TunnelCaptureStatesBypass(t *testing.T) {
	cfg, snap, best := tunnelCaptureFixture("::/0")
	fs := analyzeDefaultRouteOwner(cfg, snap, best)
	if len(fs) != 1 || fs[0].Level != LevelWarn || fs[0].Client != "ac-corp" {
		t.Fatalf("want one WARN for ac-corp, got %+v", fs)
	}
	for _, want := range []string{"IPv6", "bypassing Pilot policy", `"Ethernet 2"`} {
		if !strings.Contains(fs[0].Message, want) {
			t.Errorf("message missing %q: %q", want, fs[0].Message)
		}
	}
	if !strings.Contains(fs[0].Suggestion, "Disable-NetAdapterBinding") {
		t.Errorf("suggestion should give the concrete IPv6 close-off command: %q", fs[0].Suggestion)
	}
	if strings.Contains(fs[0].Suggestion, "re-installs") {
		t.Errorf("IPv6/v4-only case must NOT suggest re-install (nothing to re-install): %q", fs[0].Suggestion)
	}
}

// IPv4 capture keeps the original semantics: sing-box CAN re-install its v4
// routes, so the restart CTA is correct.
func TestAnalyzeDefaultRouteOwner_IPv4TunnelCaptureKeepsReinstallCTA(t *testing.T) {
	cfg, snap, best := tunnelCaptureFixture("0.0.0.0/0")
	fs := analyzeDefaultRouteOwner(cfg, snap, best)
	if len(fs) != 1 || fs[0].Level != LevelWarn {
		t.Fatalf("want one WARN, got %+v", fs)
	}
	if !strings.Contains(fs[0].Message, "IPv4 Pilot route MISSING") {
		t.Errorf("IPv4 message changed unexpectedly: %q", fs[0].Message)
	}
	if !strings.Contains(fs[0].Suggestion, "re-installs its routes") {
		t.Errorf("IPv4 suggestion should keep the re-install CTA: %q", fs[0].Suggestion)
	}
}

// When the user DID wire IPv6 into the TUN (inet6_address override), a missing
// v6 route is a genuine re-install condition — keep the original CTA.
func TestAnalyzeDefaultRouteOwner_IPv6WithInet6ConfiguredKeepsReinstall(t *testing.T) {
	cfg, snap, best := tunnelCaptureFixture("::/0")
	cfg.SingBox.Overrides.ExtraInbounds = []map[string]any{
		{"type": "tun", "inet6_address": "fdfe:dcba:9876::1/126"},
	}
	fs := analyzeDefaultRouteOwner(cfg, snap, best)
	if len(fs) != 1 {
		t.Fatalf("want one finding, got %+v", fs)
	}
	if !strings.Contains(fs[0].Suggestion, "re-installs its routes") {
		t.Errorf("v6-configured TUN should keep the re-install CTA: %q", fs[0].Suggestion)
	}
}
