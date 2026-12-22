package dynbypass

import (
	"bytes"
	"fmt"
	"net/netip"
	"testing"

	"singbox-watchdog/internal/sbgen"
)

var testTUN = netip.MustParsePrefix("172.19.0.0/30")

// The empty body must be byte-identical to the generator's initial file so
// the maintainers' compare-before-write never fights render's materialised
// files (each spurious mismatch would be one fswatch reload per tick).
func TestRenderBody_EmptyMatchesGeneratorSeed(t *testing.T) {
	if !bytes.Equal(RenderBody(nil), sbgen.DynamicBypassRuleSetEmpty) {
		t.Fatalf("RenderBody(nil) = %q, want sbgen.DynamicBypassRuleSetEmpty %q",
			RenderBody(nil), sbgen.DynamicBypassRuleSetEmpty)
	}
}

func TestRenderBody_RoundTripSorted(t *testing.T) {
	body := RenderBody([]string{"9.9.9.9/32", "1.1.1.1/32", "5.5.5.5/32"})
	got := ParseCIDRs(body)
	want := []string{"1.1.1.1/32", "5.5.5.5/32", "9.9.9.9/32"}
	if len(got) != len(want) {
		t.Fatalf("ParseCIDRs = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ParseCIDRs = %v, want %v (sorted)", got, want)
		}
	}
	// Deterministic: same input in another order renders the same bytes.
	if !bytes.Equal(body, RenderBody([]string{"5.5.5.5/32", "9.9.9.9/32", "1.1.1.1/32"})) {
		t.Fatal("RenderBody is not order-independent")
	}
}

func TestParseCIDRs_GarbageIsEmpty(t *testing.T) {
	if got := ParseCIDRs([]byte("not json")); got != nil {
		t.Fatalf("ParseCIDRs(garbage) = %v, want nil", got)
	}
	if got := ParseCIDRs(nil); got != nil {
		t.Fatalf("ParseCIDRs(nil) = %v, want nil", got)
	}
}

func TestEligibleResolver(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"192.168.1.1", true},   // LAN gateway resolver — the main use case
		{"10.205.0.51", true},  // VPN-pushed corp resolver
		{"1.1.1.1", true},       // public resolver configured on an adapter
		{"127.0.0.1", false},    // loopback never traverses the TUN
		{"0.0.0.0", false},      // unspecified
		{"169.254.10.10", false}, // link-local garbage from a dead DHCP
		{"224.0.0.251", false},  // multicast
		{"172.19.0.2", false},   // the TUN's own DNS — hijack must keep winning
	}
	for _, tc := range cases {
		if got := EligibleResolver(netip.MustParseAddr(tc.addr), testTUN); got != tc.want {
			t.Errorf("EligibleResolver(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
	if EligibleResolver(netip.MustParseAddr("2606:4700:4700::1111"), testTUN) {
		t.Error("IPv6 resolver must be ineligible (TUN is v4-only)")
	}
}

func TestEligibleEndpoint(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"198.51.100.70", true},   // a real VPN node
		{"203.0.113.89", true},    // Cisco endpoint
		{"10.205.0.51", false},  // corp subnet keeps its policy route
		{"192.168.1.10", false},  // LAN keeps the user's rule
		{"172.16.5.5", false},    // RFC1918
		{"100.64.0.7", false},    // CGNAT
		{"192.0.2.1", false},     // TEST-NET-1 — DNS canary must stay hijackable
		{"255.255.255.255", false},
		{"127.0.0.1", false},
		{"172.19.0.1", false}, // TUN subnet
	}
	for _, tc := range cases {
		if got := EligibleEndpoint(netip.MustParseAddr(tc.addr), testTUN); got != tc.want {
			t.Errorf("EligibleEndpoint(%s) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestMergeEndpoints_UnionPersists(t *testing.T) {
	merged := MergeEndpoints([]string{"1.1.1.1/32", "2.2.2.2/32"}, []string{"2.2.2.2/32", "3.3.3.3/32"})
	want := []string{"1.1.1.1/32", "2.2.2.2/32", "3.3.3.3/32"}
	if len(merged) != len(want) {
		t.Fatalf("MergeEndpoints = %v, want %v", merged, want)
	}
	for i := range want {
		if merged[i] != want[i] {
			t.Fatalf("MergeEndpoints = %v, want %v", merged, want)
		}
	}
}

func TestMergeEndpoints_CapPrefersObserved(t *testing.T) {
	existing := make([]string, EndpointCap)
	for i := range existing {
		existing[i] = fmt.Sprintf("10.0.%d.%d/32", i/256, i%256)
	}
	observed := []string{"203.0.113.7/32"}
	merged := MergeEndpoints(existing, observed)
	if len(merged) > EndpointCap {
		t.Fatalf("merged len = %d, want <= %d", len(merged), EndpointCap)
	}
	found := false
	for _, c := range merged {
		if c == "203.0.113.7/32" {
			found = true
		}
	}
	if !found {
		t.Fatal("freshly observed endpoint dropped under cap pressure")
	}
}

func TestNormalizeProcessName(t *testing.T) {
	for in, want := range map[string]string{
		"karingService.exe": "karingservice",
		"karingService":     "karingservice",
		"  OpenVPN.EXE ":    "openvpn",
	} {
		if got := NormalizeProcessName(in); got != want {
			t.Errorf("NormalizeProcessName(%q) = %q, want %q", in, got, want)
		}
	}
}
