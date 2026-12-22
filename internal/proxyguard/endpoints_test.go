package proxyguard

import (
	"reflect"
	"testing"

	"singbox-watchdog/internal/config"
)

func TestEndpointBypassPatterns_MapsExpressibleCIDRs(t *testing.T) {
	cfg := &config.Config{}
	cfg.SingBox.TUNRouteExcludeAddress = []string{
		"203.0.113.89/32",   // Cisco gateway -> literal
		"192.168.7.0/24",   // corp-y underlay -> a.b.c.*
		"10.0.0.0/8",       // -> a.*
		"172.16.0.0/16",    // -> a.b.*
		"172.20.0.0/14",    // not expressible -> skipped
		"2001:db8::/32",    // IPv6 -> skipped
		" 203.0.113.89/32 ", // duplicate with whitespace
		"198.51.100.70",     // bare address -> literal
		"garbage",
	}
	got := EndpointBypassPatterns(cfg)
	want := []string{"10.*", "172.16.*", "192.168.7.*", "198.51.100.70", "203.0.113.89"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("patterns = %v, want %v", got, want)
	}
	if EndpointBypassPatterns(nil) != nil || EndpointBypassPatterns(&config.Config{}) != nil {
		t.Fatal("nil/empty config must yield nil")
	}
}

// The union keeps the domain entries the guard always managed and adds the
// endpoints; run.go feeds exactly this to Acquire / WatchRuntime.
func TestEntriesForConfig_UnionOfDomainsAndEndpoints(t *testing.T) {
	cfg := &config.Config{
		DefaultProfile: "p",
		Clients: map[string]config.ClientSpec{
			"ac": {Type: config.TypeTunnel, Kind: "cisco", Adapter: "Ethernet 2"},
		},
		Profiles: map[string][]string{"p": {"ac"}},
	}
	cfg.Routing.Rules = []config.RouteRule{{Match: config.RouteMatch{DomainSuffix: []string{".corp-x.example"}}, Outbound: "via:ac"}}
	cfg.SingBox.TUNRouteExcludeAddress = []string{"203.0.113.89/32"}
	got := EntriesForConfig(cfg, "p")
	want := []string{"*.corp-x.example", "203.0.113.89"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("entries = %v, want %v", got, want)
	}
}

// Live specimen 2026-09-03: the list Karing writes plus the guard's domains.
// The Cisco gateway IP must NOT be covered by *.corp-x.example — that is the
// whole incident — while private ranges are covered by Karing's wildcards.
func TestBypassCovers_WinINETSemantics(t *testing.T) {
	override := "<-loopback>;localhost;*.local;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*;*.corp-x.example;*.corp-y.example;<local>"
	cases := map[string]bool{
		"203.0.113.89":      false,
		"vpn.corp-x.example": true,
		"VPN.CORP-X.EXAMPLE": true,
		"corp-x.example":     false, // *.X needs a label before the dot in WinINET
		"10.205.0.53":     true,
		"172.25.1.1":       true, // 172.2* wildcard
		"10.205.0.51":     true,
		"8.8.8.8":          false,
		"":                 false,
	}
	for host, want := range cases {
		if got := BypassCovers(override, host); got != want {
			t.Errorf("BypassCovers(%q) = %v, want %v", host, got, want)
		}
	}
	if !BypassCovers(override+";203.0.113.89", "203.0.113.89") {
		t.Fatal("literal entry must cover the gateway")
	}
	if !BypassCovers("203.0.113.*", "203.0.113.89") {
		t.Fatal("wildcard entry must cover the gateway")
	}
}

func TestPatternRepresentative(t *testing.T) {
	cases := map[string]string{
		"203.0.113.89": "203.0.113.89",
		"192.168.7.*": "192.168.7.1",
		"172.16.*":    "172.16.1.1",
		"10.*":        "10.1.1.1",
		"*.corp":      "",
		"<local>":     "",
		"172.2*":      "",
		"":            "",
	}
	for p, want := range cases {
		if got := PatternRepresentative(p); got != want {
			t.Errorf("PatternRepresentative(%q) = %q, want %q", p, got, want)
		}
	}
}

func TestIsLoopbackProxyExported(t *testing.T) {
	if !IsLoopbackProxy("127.0.0.1:3067") || IsLoopbackProxy("192.168.1.1:3128") {
		t.Fatal("exported loopback test must mirror the guard's rule")
	}
}
