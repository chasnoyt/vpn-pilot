package winnet

import (
	"net/netip"
	"testing"
)

func TestInterfaceGatewayV4_PicksTheSharedNextHopOfTheAdapter(t *testing.T) {
	gw := netip.MustParseAddr("198.51.100.1")
	routes := []Route{
		{DestinationPrefix: "10.1.0.0/16", NextHop: gw, InterfaceIndex: 4},
		{DestinationPrefix: "10.2.0.0/16", NextHop: gw, InterfaceIndex: 4},
		{DestinationPrefix: "192.0.2.53/32", NextHop: gw, InterfaceIndex: 4},
		{DestinationPrefix: "198.51.100.0/24", NextHop: netip.MustParseAddr("0.0.0.0"), InterfaceIndex: 4}, // on-link
		{DestinationPrefix: "203.0.113.0/24", NextHop: netip.MustParseAddr("198.51.100.9"), InterfaceIndex: 4},
		{DestinationPrefix: "0.0.0.0/0", NextHop: netip.MustParseAddr("192.0.2.1"), InterfaceIndex: 22}, // another adapter
		{DestinationPrefix: "::/0", NextHop: netip.MustParseAddr("fe80::1"), InterfaceIndex: 4},         // IPv6 ignored
	}
	got, ok := InterfaceGatewayV4(routes, 4)
	if !ok || got != gw {
		t.Fatalf("gateway = %v ok=%v, want %v (the next hop most of the adapter's routes use)", got, ok, gw)
	}
}

func TestInterfaceGatewayV4_NoneForOnLinkOnlyAdapters(t *testing.T) {
	routes := []Route{
		{DestinationPrefix: "10.8.0.0/24", NextHop: netip.MustParseAddr("0.0.0.0"), InterfaceIndex: 9},
		{DestinationPrefix: "10.8.0.2/32", NextHop: netip.MustParseAddr("0.0.0.0"), InterfaceIndex: 9},
	}
	if got, ok := InterfaceGatewayV4(routes, 9); ok {
		t.Fatalf("point-to-point adapter has no gateway to ask, got %v", got)
	}
}

func TestNeighborResolved(t *testing.T) {
	cases := map[string]bool{
		"00-11-22-33-44-55": true,
		"00-00-00-00-00-00": false, // what an Incomplete entry carries
		"":                  false,
	}
	for mac, want := range cases {
		if got := (Neighbor{MAC: mac}).Resolved(); got != want {
			t.Errorf("Resolved(%q) = %v, want %v", mac, got, want)
		}
	}
}
