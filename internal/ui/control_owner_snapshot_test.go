package ui

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/routediag"
	"singbox-watchdog/internal/vpnconfig"
)

func TestControlOwnerSnapshotShowsIssueAndAction(t *testing.T) {
	m := model{
		cfg: &config.Config{
			SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"},
		},
		controlSnapshot: routediag.Snapshot{
			OwnerRoutes: []routediag.Route{
				{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", InterfaceIndex: 42, RouteMetric: 1, InterfaceMetric: 1},
				{DestinationPrefix: "128.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", InterfaceIndex: 42, RouteMetric: 1, InterfaceMetric: 1},
				{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Karing TUN Network Adapter", InterfaceIndex: 60, RouteMetric: 0, InterfaceMetric: 0},
				{DestinationPrefix: "::/0", InterfaceAlias: "Karing TUN Network Adapter", InterfaceIndex: 60, RouteMetric: 0, InterfaceMetric: 0},
			},
			DNS: []routediag.DNSInterface{
				{InterfaceAlias: "VPN Pilot (sing-box-tun)", ServerAddresses: []string{"172.19.0.2"}},
				{InterfaceAlias: "Karing TUN Network Adapter", ServerAddresses: []string{"10.20.0.2"}},
			},
			Adapters: []discover.Adapter{
				{Name: "Karing TUN Network Adapter", Status: "Up", Up: true, Kind: discover.KindWinTun},
			},
		},
	}

	out := m.renderControlOwnerSnapshot(220)
	for _, want := range []string{
		"Owner snapshot",
		"ISSUE",
		"ACTION",
		"OK: no action; Pilot wins",
		"OK: /1 bypasses it",
		"FIX: turn off Karing TUN/full-route. No Pilot IPv6 guard",
		"IPv6 bypasses Pilot",
		"DNS issues",
		"DNS path: Karing TUN Network Adapter DNS ACTIVE outside Pilot",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("control owner snapshot missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "MEANING") {
		t.Fatalf("control owner snapshot should use ACTION, not MEANING:\n%s", out)
	}
	if strings.Contains(out, "PROBLEMS") {
		t.Fatalf("control owner snapshot should use ISSUE, not PROBLEMS:\n%s", out)
	}
}

func TestControlOwnerRowsOpenVPNSplitAdvice(t *testing.T) {
	cfg := &config.Config{SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"}}

	t.Run("pilot split missing", func(t *testing.T) {
		rows := controlOwnerRows(cfg, []routediag.Route{
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "OpenVPN TAP-Windows6", InterfaceIndex: 16, RouteMetric: 0, InterfaceMetric: 25},
		}, nil)
		requireOwnerAdvice(t, rows, "0.0.0.0/1", "IPv4 bypasses Pilot via OpenVPN /1", "Enable Pilot strict_route")
	})

	t.Run("pilot split exists openvpn wins", func(t *testing.T) {
		rows := controlOwnerRows(cfg, []routediag.Route{
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "OpenVPN TAP-Windows6", InterfaceIndex: 16, RouteMetric: 0, InterfaceMetric: 0},
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", InterfaceIndex: 30, RouteMetric: 0, InterfaceMetric: 10},
			{DestinationPrefix: "128.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", InterfaceIndex: 30, RouteMetric: 0, InterfaceMetric: 10},
		}, nil)
		requireOwnerAdvice(t, rows, "0.0.0.0/1", "OpenVPN /1 outranks Pilot by metric", "Press [x] to penalize OpenVPN metrics")
	})

	t.Run("local redirect gateway def1", func(t *testing.T) {
		rows := controlOwnerRows(cfg, []routediag.Route{
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", InterfaceIndex: 30, RouteMetric: 0, InterfaceMetric: 1},
			{DestinationPrefix: "128.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", InterfaceIndex: 30, RouteMetric: 0, InterfaceMetric: 1},
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "OpenVPN TAP-Windows6", InterfaceIndex: 16, RouteMetric: 0, InterfaceMetric: 25},
		}, []vpnconfig.Profile{{
			Type: "openvpn",
			FullTunnel: []vpnconfig.FullTunnelDirective{{
				Directive: "redirect-gateway def1",
				Path:      `C:\Users\owner\OpenVPN\config\corp.ovpn`,
			}},
		}})
		requireOwnerAdvice(t, rows, "0.0.0.0/1", "OpenVPN profile requests full-tunnel", "Remove redirect-gateway def1 or use split-tunnel profile")
	})

	t.Run("server pushed full tunnel", func(t *testing.T) {
		rows := controlOwnerRows(cfg, []routediag.Route{
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", InterfaceIndex: 30, RouteMetric: 0, InterfaceMetric: 1},
			{DestinationPrefix: "128.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", InterfaceIndex: 30, RouteMetric: 0, InterfaceMetric: 1},
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "OpenVPN TAP-Windows6", InterfaceIndex: 16, RouteMetric: 0, InterfaceMetric: 25},
		}, nil)
		requireOwnerAdvice(t, rows, "0.0.0.0/1", "OpenVPN/server pushes full-tunnel /1", "Ask for split-tunnel OpenVPN profile")
	})
}

func requireOwnerAdvice(t *testing.T, rows []controlOwnerRow, prefix, issue, action string) {
	t.Helper()
	for _, row := range rows {
		if row.route.DestinationPrefix != prefix || !strings.Contains(strings.ToLower(row.route.InterfaceAlias), "openvpn") {
			continue
		}
		if row.issue != issue || row.action != action {
			t.Fatalf("unexpected advice for %s: issue=%q action=%q", prefix, row.issue, row.action)
		}
		return
	}
	t.Fatalf("missing OpenVPN row for %s: %#v", prefix, rows)
}
