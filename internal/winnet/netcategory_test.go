package winnet

import "testing"

func TestFindIfRowByAlias(t *testing.T) {
	rows := []IfRow2{
		{Alias: "Wi-Fi", InterfaceGuid: "{AAAA}"},
		{Alias: "singbox-master-tun ", InterfaceGuid: "{BBBB}"},
		{Alias: "OpenVPN TAP-Windows6"},
	}
	if r, ok := findIfRowByAlias(rows, "SingBox-Master-TUN"); !ok || r.InterfaceGuid != "{BBBB}" {
		t.Fatalf("alias match must be case-insensitive and trim whitespace, got %+v ok=%v", r, ok)
	}
	if _, ok := findIfRowByAlias(rows, "karing-tun"); ok {
		t.Fatal("unknown alias must not match")
	}
	if _, ok := findIfRowByAlias(rows, "  "); ok {
		t.Fatal("blank alias must not match anything")
	}
}

// The names double as PowerShell parameter values (Set-NetFirewallProfile
// -Profile, Set-NetConnectionProfile -NetworkCategory); a rename here breaks
// every CTA that splices them in.
func TestNetworkCategoryString(t *testing.T) {
	cases := map[NetworkCategory]string{
		NetworkCategoryPublic:  "Public",
		NetworkCategoryPrivate: "Private",
		NetworkCategoryDomain:  "Domain",
		NetworkCategory(7):     "category(7)",
	}
	for c, want := range cases {
		if got := c.String(); got != want {
			t.Errorf("%d: want %q, got %q", int(c), want, got)
		}
	}
}
