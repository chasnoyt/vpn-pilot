package control

import (
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/psquote"
	"singbox-watchdog/internal/routediag"
)

func TestProxyTUNDisableTargetsFindsActiveProxyTUNOnly(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"},
		Clients: map[string]config.ClientSpec{
			"karing": {
				Type: config.TypeProxy,
				Kind: config.KindKaring,
				Port: 3067,
			},
			"openvpn": {
				Type:    config.TypeTunnel,
				Kind:    config.KindOpenVPN,
				Adapter: "OpenVPN Data Channel Offload",
			},
		},
		Profiles:       map[string][]string{"default": {"karing", "openvpn"}},
		DefaultProfile: "default",
	}
	snap := routediag.Snapshot{
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
			{Name: "Karing TUN Network Adapter", Up: true, Status: "Up", Kind: discover.KindWinTun},
			{Name: "OpenVPN Data Channel Offload", Up: true, Status: "Up", Kind: discover.KindOpenVPN},
			{Name: "Wi-Fi", Up: true, Status: "Up", Kind: discover.KindPhysical},
		},
	}

	targets := ProxyTUNDisableTargets(cfg, "default", snap)
	if len(targets) != 1 {
		t.Fatalf("targets = %#v", targets)
	}
	if targets[0].InterfaceAlias != "Karing TUN Network Adapter" || targets[0].Client != "karing" {
		t.Fatalf("unexpected target: %#v", targets[0])
	}
}

func TestProxyTUNDisableTargetsSkipsDownAndSingBoxAdapters(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"},
		Clients: map[string]config.ClientSpec{
			"karing": {
				Type: config.TypeProxy,
				Kind: config.KindKaring,
				Port: 3067,
			},
		},
		Profiles:       map[string][]string{"default": {"karing"}},
		DefaultProfile: "default",
	}
	snap := routediag.Snapshot{
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
			{Name: "Karing TUN Network Adapter", Up: false, Status: "Disconnected", Kind: discover.KindWinTun},
		},
	}

	if targets := ProxyTUNDisableTargets(cfg, "default", snap); len(targets) != 0 {
		t.Fatalf("expected no targets, got %#v", targets)
	}
}

func TestProxyTUNEnableTargetsFindsDisabledProxyTUNOnly(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"},
		Clients: map[string]config.ClientSpec{
			"karing": {
				Type: config.TypeProxy,
				Kind: config.KindKaring,
				Port: 3067,
			},
			"openvpn": {
				Type:    config.TypeTunnel,
				Kind:    config.KindOpenVPN,
				Adapter: "OpenVPN Data Channel Offload",
			},
		},
		Profiles:       map[string][]string{"default": {"karing", "openvpn"}},
		DefaultProfile: "default",
	}
	snap := routediag.Snapshot{
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: false, Status: "Disabled", Kind: discover.KindWinTun},
			{Name: "Karing TUN Network Adapter", Up: false, Status: "Disabled", Kind: discover.KindWinTun},
			{Name: "Karing Active TUN", Up: true, Status: "Up", Kind: discover.KindWinTun},
			{Name: "OpenVPN Data Channel Offload", Up: false, Status: "Disabled", Kind: discover.KindOpenVPN},
			{Name: "Wi-Fi", Up: false, Status: "Disabled", Kind: discover.KindPhysical},
		},
	}

	targets := ProxyTUNEnableTargets(cfg, "default", snap)
	if len(targets) != 1 {
		t.Fatalf("targets = %#v", targets)
	}
	if targets[0].InterfaceAlias != "Karing TUN Network Adapter" || targets[0].Client != "karing" {
		t.Fatalf("unexpected target: %#v", targets[0])
	}
}

func TestEscapePSSingleQuoted(t *testing.T) {
	if got := psquote.Escape("Bob's TUN"); got != "Bob''s TUN" {
		t.Fatalf("escape = %q", got)
	}
}
