package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/routediag"
)

func TestFormatRouteWinner(t *testing.T) {
	w := routediag.RouteWinner{
		At:              time.Date(2026, 5, 9, 10, 30, 45, 0, time.UTC),
		InterfaceAlias:  "Karing TUN Network Adapter",
		InterfaceIndex:  7,
		RouteMetric:     1,
		InterfaceMetric: 2,
	}
	got := formatRouteWinner(w)
	if !strings.Contains(got, "Karing") {
		t.Errorf("missing owner short name: %q", got)
	}
	if !strings.Contains(got, "metric=1+2=3") {
		t.Errorf("missing metric trail: %q", got)
	}
}

func TestIPv6MirrorSummary_NoRoutes(t *testing.T) {
	got, sev := ipv6MirrorSummary(nil, routediag.Snapshot{})
	if !strings.Contains(got, "no IPv6") {
		t.Errorf("expected no-IPv6 hint, got %q", got)
	}
	if sev != "info" {
		t.Errorf("severity = %q, want info", sev)
	}
}

func TestIPv6MirrorSummary_PilotSplit(t *testing.T) {
	cfg := &config.Config{SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"}}
	snap := routediag.Snapshot{OwnerRoutes: []routediag.Route{
		{DestinationPrefix: "::/1", InterfaceAlias: "VPN Pilot (sing-box-tun)"},
		{DestinationPrefix: "8000::/1", InterfaceAlias: "VPN Pilot (sing-box-tun)"},
		{DestinationPrefix: "::/0", InterfaceAlias: "Some ISP"},
	}}
	got, sev := ipv6MirrorSummary(cfg, snap)
	if sev != "ok" {
		t.Errorf("severity = %q, want ok", sev)
	}
	if !strings.Contains(got, "::/1") {
		t.Errorf("expected split-route mention: %q", got)
	}
}

func TestIPv6MirrorSummary_NonPilotDefault(t *testing.T) {
	cfg := &config.Config{SingBox: config.SingBox{TUNInterface: "VPN Pilot"}}
	snap := routediag.Snapshot{OwnerRoutes: []routediag.Route{
		{DestinationPrefix: "::/0", InterfaceAlias: "Karing TUN"},
	}}
	got, sev := ipv6MirrorSummary(cfg, snap)
	if sev != "warn" {
		t.Errorf("severity = %q, want warn", sev)
	}
	if !strings.Contains(got, "leak risk") {
		t.Errorf("expected leak-risk note: %q", got)
	}
}

func TestIPv6MirrorSummary_PilotFullTunnel(t *testing.T) {
	cfg := &config.Config{SingBox: config.SingBox{TUNInterface: "VPN Pilot"}}
	snap := routediag.Snapshot{OwnerRoutes: []routediag.Route{
		{DestinationPrefix: "::/0", InterfaceAlias: "VPN Pilot"},
	}}
	_, sev := ipv6MirrorSummary(cfg, snap)
	if sev != "ok" {
		t.Errorf("Pilot owns ::/0 should be ok, got %q", sev)
	}
}

func TestNRPTResolvesVia_Loopback_MatchesYAMLRule(t *testing.T) {
	cfg := &config.Config{
		DNS: config.DNS{
			Servers: []config.DNSServer{{Tag: "dns-cf", Address: "https://1.1.1.1/dns-query", Detour: "via:karing"}},
			Rules:   []config.DNSRule{{DomainSuffix: []string{".acme.example"}, Server: "dns-cf"}},
		},
	}
	got := nrptResolvesVia(cfg, routediag.NRPTRule{
		Namespace:   []string{".acme.example"},
		NameServers: []string{"127.0.0.1"},
	})
	if !strings.Contains(got, "sing-box DNS") {
		t.Errorf("loopback should route through sing-box: %q", got)
	}
	if !strings.Contains(got, "dns-cf") || !strings.Contains(got, "via:karing") {
		t.Errorf("missing matched DNS rule trail: %q", got)
	}
}

func TestNRPTResolvesVia_External(t *testing.T) {
	cfg := &config.Config{}
	got := nrptResolvesVia(cfg, routediag.NRPTRule{
		Namespace:   []string{".corp.example"},
		NameServers: []string{"10.1.1.1"},
	})
	if !strings.Contains(got, "external") || !strings.Contains(got, "bypasses") {
		t.Errorf("external NS should warn about bypass: %q", got)
	}
}

func TestNRPTResolvesVia_LoopbackDefaultChain(t *testing.T) {
	cfg := &config.Config{
		DNS: config.DNS{Servers: []config.DNSServer{{Tag: "dns-default", Address: "1.1.1.1", Detour: "direct"}}},
	}
	got := nrptResolvesVia(cfg, routediag.NRPTRule{
		Namespace:   []string{".unmatched.example"},
		NameServers: []string{"127.0.0.1:53"},
	})
	if !strings.Contains(got, "default") || !strings.Contains(got, "dns-default") {
		t.Errorf("unmatched namespace should fall back to default DNS chain: %q", got)
	}
}

func TestNRPTResolvesVia_EmptyNameServers(t *testing.T) {
	got := nrptResolvesVia(nil, routediag.NRPTRule{Namespace: []string{".x"}})
	if got != "?" {
		t.Errorf("missing name servers should yield ?, got %q", got)
	}
}
