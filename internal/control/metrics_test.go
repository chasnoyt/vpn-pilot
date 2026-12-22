package control

import (
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/routediag"
)

func TestMetricTargetsPenalizesCompetingVPNLikeInterfaces(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"},
	}
	snap := routediag.Snapshot{
		DefaultRoutes: []routediag.Route{
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Karing TUN Network Adapter", InterfaceIndex: 60, InterfaceMetric: 0},
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Wi-Fi", InterfaceIndex: 21, InterfaceMetric: 45},
		},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
			{Name: "Karing TUN Network Adapter", Up: true, Kind: discover.KindWinTun},
			{Name: "OpenVPN Data Channel Offload", Up: true, Kind: discover.KindOpenVPN},
			{Name: "Wi-Fi", Up: true, Kind: discover.KindPhysical},
		},
		IPInterfaces: []routediag.IPInterface{
			{InterfaceAlias: "VPN Pilot (sing-box-tun)", InterfaceIndex: 61, AddressFamily: "IPv4", InterfaceMetric: 1},
			{InterfaceAlias: "Karing TUN Network Adapter", InterfaceIndex: 60, AddressFamily: "IPv4", InterfaceMetric: 0},
			{InterfaceAlias: "Karing TUN Network Adapter", InterfaceIndex: 60, AddressFamily: "IPv6", InterfaceMetric: 0},
			{InterfaceAlias: "OpenVPN Data Channel Offload", InterfaceIndex: 44, AddressFamily: "IPv4", InterfaceMetric: 25},
			{InterfaceAlias: "Wi-Fi", InterfaceIndex: 21, AddressFamily: "IPv4", InterfaceMetric: 45},
		},
	}

	changes := MetricTargets(cfg, "default", snap, 9999)
	if len(changes) != 3 {
		t.Fatalf("changes = %#v", changes)
	}
	for _, change := range changes {
		if change.InterfaceAlias == "VPN Pilot (sing-box-tun)" || change.InterfaceAlias == "Wi-Fi" {
			t.Fatalf("should not penalize %q: %#v", change.InterfaceAlias, changes)
		}
		if change.NewMetric != 9999 {
			t.Fatalf("NewMetric = %d", change.NewMetric)
		}
	}
}

func TestMetricTargetsSkipsAlreadyPessimizedMetric(t *testing.T) {
	cfg := &config.Config{SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"}}
	snap := routediag.Snapshot{
		Adapters: []discover.Adapter{
			{Name: "Karing TUN Network Adapter", Up: true, Kind: discover.KindWinTun},
		},
		IPInterfaces: []routediag.IPInterface{
			{InterfaceAlias: "Karing TUN Network Adapter", InterfaceIndex: 60, AddressFamily: "IPv4", InterfaceMetric: 9999},
		},
	}
	if changes := MetricTargets(cfg, "default", snap, 9999); len(changes) != 0 {
		t.Fatalf("expected no changes, got %#v", changes)
	}
}

func TestRestoreTargetsPicksUpPenalizedVPNInterfacesOnly(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"},
	}
	snap := routediag.Snapshot{
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
			{Name: "Karing TUN Network Adapter", Up: true, Kind: discover.KindWinTun},
			{Name: "OpenVPN Data Channel Offload", Up: true, Kind: discover.KindOpenVPN},
			{Name: "Wi-Fi", Up: true, Kind: discover.KindPhysical},
		},
		IPInterfaces: []routediag.IPInterface{
			// sing-box's own TUN, even if pinned, must not be restored.
			{InterfaceAlias: "VPN Pilot (sing-box-tun)", InterfaceIndex: 61, AddressFamily: "IPv4", InterfaceMetric: 9999, AutomaticMetric: false},
			// Karing IPv4 was penalized — should be picked up.
			{InterfaceAlias: "Karing TUN Network Adapter", InterfaceIndex: 60, AddressFamily: "IPv4", InterfaceMetric: 9999, AutomaticMetric: false},
			// Karing IPv6 also penalized — should be picked up too.
			{InterfaceAlias: "Karing TUN Network Adapter", InterfaceIndex: 60, AddressFamily: "IPv6", InterfaceMetric: 9999, AutomaticMetric: false},
			// OpenVPN already automatic — must skip.
			{InterfaceAlias: "OpenVPN Data Channel Offload", InterfaceIndex: 44, AddressFamily: "IPv4", InterfaceMetric: 25, AutomaticMetric: true},
			// Physical Wi-Fi at high metric but not VPN-like — must skip.
			{InterfaceAlias: "Wi-Fi", InterfaceIndex: 21, AddressFamily: "IPv4", InterfaceMetric: 9999, AutomaticMetric: false},
		},
	}

	changes := RestoreTargets(cfg, "default", snap, 9999)
	if len(changes) != 2 {
		t.Fatalf("changes = %#v", changes)
	}
	for _, c := range changes {
		if c.InterfaceAlias != "Karing TUN Network Adapter" {
			t.Fatalf("unexpected interface restored: %#v", c)
		}
		if c.OldMetric != 9999 {
			t.Fatalf("OldMetric = %d, want 9999", c.OldMetric)
		}
	}
}

func TestRestoreTargetsSkipsBelowThresholdManualMetrics(t *testing.T) {
	cfg := &config.Config{SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"}}
	snap := routediag.Snapshot{
		Adapters: []discover.Adapter{
			{Name: "Karing TUN Network Adapter", Up: true, Kind: discover.KindWinTun},
		},
		IPInterfaces: []routediag.IPInterface{
			// User has set their own manual 5000 — below the 9999 threshold; we
			// must not clobber that since it was not from our penalize action.
			{InterfaceAlias: "Karing TUN Network Adapter", InterfaceIndex: 60, AddressFamily: "IPv4", InterfaceMetric: 5000, AutomaticMetric: false},
		},
	}
	if changes := RestoreTargets(cfg, "default", snap, 9999); len(changes) != 0 {
		t.Fatalf("expected no changes, got %#v", changes)
	}
}
