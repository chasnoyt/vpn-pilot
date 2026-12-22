package wslintegration

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/winnet"
)

func wslAdapters() []winnet.AdapterAddress {
	return []winnet.AdapterAddress{
		{Name: "Wi-Fi", Description: "Intel Wireless", IfIndex: 12, OperStatusUp: true},
		{Name: "vEthernet (WSL)", Description: "Hyper-V Virtual Ethernet Adapter", IfIndex: 45, OperStatusUp: true},
	}
}

// routes as the host actually carries them for WSL2: the /20 LAN subnet on the
// WSL interface, plus host/broadcast /32s and the Wi-Fi default that must be
// ignored.
func wslRoutes() []winnet.Route {
	return []winnet.Route{
		{DestinationPrefix: "0.0.0.0/0", InterfaceIndex: 12},               // Wi-Fi default — wrong iface
		{DestinationPrefix: "172.24.160.1/32", InterfaceIndex: 45},         // host IP — skip (/32)
		{DestinationPrefix: "172.24.175.255/32", InterfaceIndex: 45},       // broadcast — skip (/32)
		{DestinationPrefix: "172.24.160.0/20", InterfaceIndex: 45},         // the WSL subnet
		{DestinationPrefix: "224.0.0.0/4", InterfaceIndex: 45},             // multicast — non-private, skip
		{DestinationPrefix: "127.0.0.0/8", InterfaceIndex: 1, Loopback: true},
	}
}

func TestDeriveNet_HappyPath(t *testing.T) {
	gw, subnet, prefix, ok := DeriveNet(wslAdapters(), wslRoutes())
	if !ok {
		t.Fatal("expected WSL net to resolve")
	}
	if gw != "172.24.160.1" || subnet != "172.24.160.0/20" || prefix != 20 {
		t.Errorf("got gw=%q subnet=%q prefix=%d; want 172.24.160.1 / 172.24.160.0/20 / 20", gw, subnet, prefix)
	}
}

func TestDeriveNet_NoWSLAdapter(t *testing.T) {
	adapters := []winnet.AdapterAddress{{Name: "Ethernet", Description: "Realtek", IfIndex: 3, OperStatusUp: true}}
	if _, _, _, ok := DeriveNet(adapters, wslRoutes()); ok {
		t.Error("no WSL adapter -> not resolved")
	}
}

func TestDeriveNet_WSLAdapterDown(t *testing.T) {
	adapters := []winnet.AdapterAddress{{Name: "vEthernet (WSL)", IfIndex: 45, OperStatusUp: false}}
	if _, _, _, ok := DeriveNet(adapters, wslRoutes()); ok {
		t.Error("down WSL adapter -> not resolved")
	}
}

func TestDeriveNet_NoSubnetRouteOnlyHostRoutes(t *testing.T) {
	routes := []winnet.Route{
		{DestinationPrefix: "172.24.160.1/32", InterfaceIndex: 45},
		{DestinationPrefix: "0.0.0.0/0", InterfaceIndex: 12},
	}
	if _, _, _, ok := DeriveNet(wslAdapters(), routes); ok {
		t.Error("no on-link subnet route -> not resolved (host /32 must be skipped)")
	}
}

func TestDeriveNet_FeedsNewPlanWithRealSubnet(t *testing.T) {
	gw, subnet, prefix, ok := DeriveNet(wslAdapters(), wslRoutes())
	if !ok {
		t.Fatal("derive failed")
	}
	p, ok := NewPlan(gw, prefix, 18080, "Ubuntu")
	if !ok || p.Subnet != subnet {
		t.Fatalf("NewPlan subnet=%q ok=%v; want %q/true", p.Subnet, ok, subnet)
	}
	if !strings.Contains(p.FirewallAllowCommand(), "-RemoteAddress 172.24.160.0/20") {
		t.Errorf("firewall command should carry the derived subnet:\n%s", p.FirewallAllowCommand())
	}
}
