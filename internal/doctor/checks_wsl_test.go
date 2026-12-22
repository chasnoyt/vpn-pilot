package doctor

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

func TestCheckWSLEgress_FlagsActiveWSLNetwork(t *testing.T) {
	sys := System{Adapters: func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "Wi-Fi", Description: "Intel Wireless", Up: true},
			{Name: "vEthernet (WSL)", Description: "Hyper-V Virtual Ethernet Adapter", Up: true},
		}
	}}
	f, ok := findingFor(checkWSLEgress(nil, sys), "wsl.egress")
	if !ok {
		t.Fatal("expected a wsl.egress finding when vEthernet (WSL) is up")
	}
	if f.Level != LevelInfo {
		t.Errorf("level = %v, want LevelInfo (fact, not WARN — Docker Desktop also raises this adapter)", f.Level)
	}
}

func TestCheckWSLEgress_SilentWhenNoWSLAdapter(t *testing.T) {
	sys := System{Adapters: func() []discover.Adapter {
		return []discover.Adapter{{Name: "Ethernet", Description: "Realtek Gaming 2.5GbE", Up: true}}
	}}
	if _, ok := findingFor(checkWSLEgress(nil, sys), "wsl.egress"); ok {
		t.Error("no WSL adapter -> no finding")
	}
}

func TestCheckWSLEgress_SilentWhenWSLAdapterDown(t *testing.T) {
	sys := System{Adapters: func() []discover.Adapter {
		return []discover.Adapter{{Name: "vEthernet (WSL)", Up: false}}
	}}
	if _, ok := findingFor(checkWSLEgress(nil, sys), "wsl.egress"); ok {
		t.Error("down WSL adapter -> no finding")
	}
}

func TestCheckWSLEgress_NilAdaptersIsSafe(t *testing.T) {
	if got := checkWSLEgress(nil, System{}); got != nil {
		t.Errorf("nil Adapters -> nil findings, got %+v", got)
	}
}

func TestWSLNetworkActive_MatchesOnDescription(t *testing.T) {
	if !wslNetworkActive([]discover.Adapter{
		{Name: "Ethernet 3", Description: "Hyper-V Virtual Ethernet Adapter (vEthernet (WSL))", Up: true},
	}) {
		t.Error("should match WSL adapter via Description when Name is generic")
	}
}

func TestCheckWSLEgress_ConcreteWhenWSLNetResolves(t *testing.T) {
	sys := System{
		Adapters: func() []discover.Adapter {
			return []discover.Adapter{{Name: "vEthernet (WSL)", Up: true}}
		},
		WSLNet: func() (string, string, int, bool) { return "172.24.160.1", "172.24.160.0/20", 20, true },
	}
	f, ok := findingFor(checkWSLEgress(&config.Config{}, sys), "wsl.egress")
	if !ok {
		t.Fatal("expected wsl.egress finding")
	}
	if !strings.Contains(f.Message, "172.24.160.0/20") {
		t.Errorf("message should name the concrete subnet: %q", f.Message)
	}
	for _, want := range []string{"New-NetFirewallRule", "172.24.160.0/20", "/etc/profile.d/vpn-pilot-proxy.sh"} {
		if !strings.Contains(f.Suggestion, want) {
			t.Errorf("suggestion missing %q: %q", want, f.Suggestion)
		}
	}
}

func TestBridgePortFromConfig(t *testing.T) {
	cases := []struct {
		listen string
		want   int
	}{
		{"127.0.0.1:18082", 18082},
		{"0.0.0.0:18080", 18080},
		{"", 18080},
		{"garbage", 18080},
	}
	if got := bridgePortFromConfig(nil); got != 18080 {
		t.Errorf("nil cfg -> 18080, got %d", got)
	}
	for _, c := range cases {
		got := bridgePortFromConfig(&config.Config{EgressBridge: config.EgressBridge{Listen: c.listen}})
		if got != c.want {
			t.Errorf("Listen %q -> %d, want %d", c.listen, got, c.want)
		}
	}
}
