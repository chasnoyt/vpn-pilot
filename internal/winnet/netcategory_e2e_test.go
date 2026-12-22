//go:build windows && e2e_winnet

package winnet

import (
	"errors"
	"testing"
)

// Live check of the two facts behind the B133 attribution.
// Run: go test -tags=e2e_winnet -v -count=1 ./internal/winnet/
//
// Both must work unelevated: FirewallProfiles reads registry keys every user
// can open, and Network List Manager is a user-accessible COM service. The
// category of the pilot TUN is asserted only when that adapter exists and is
// up; a machine without it must still pass on the Wi-Fi/Ethernet mapping.
func TestE2E_LiveFirewallProfilesAndTUNCategory(t *testing.T) {
	profiles, err := FirewallProfiles()
	if err != nil {
		t.Fatalf("FirewallProfiles: %v", err)
	}
	for _, cat := range []NetworkCategory{NetworkCategoryDomain, NetworkCategoryPrivate, NetworkCategoryPublic} {
		p, ok := profiles[cat]
		if !ok {
			t.Fatalf("profile %s missing from result %+v", cat, profiles)
		}
		t.Logf("%-7s enabled=%v blockAllInbound=%v fromPolicy=%v", cat, p.Enabled, p.BlockAllInbound, p.FromPolicy)
	}

	cats, err := nlmAdapterCategories()
	if err != nil {
		t.Fatalf("nlmAdapterCategories: %v", err)
	}
	if len(cats) == 0 {
		t.Fatal("NLM reported no network connections at all — vtable slots or GUID formatting are off")
	}
	for guid, cat := range cats {
		if cat < NetworkCategoryPublic || cat > NetworkCategoryDomain {
			t.Fatalf("adapter %s: category %d outside NLM_NETWORK_CATEGORY range", guid, int(cat))
		}
	}
	t.Logf("NLM knows %d connected adapter(s)", len(cats))

	rows, err := IfTable2()
	if err != nil {
		t.Fatalf("IfTable2: %v", err)
	}
	matched := 0
	for _, r := range rows {
		if cat, ok := cats[r.InterfaceGuid]; ok {
			matched++
			t.Logf("%-32q -> %s", r.Alias, cat)
		}
	}
	if matched == 0 {
		t.Fatal("no IfTable2 interface GUID matched an NLM connection — the join key is wrong")
	}

	const tun = "singbox-master-tun"
	cat, err := AdapterNetworkCategory(tun)
	switch {
	case err == nil:
		t.Logf("%s -> %s", tun, cat)
	case errors.Is(err, ErrNoNetwork):
		t.Logf("%s present but no network attached (TUN down): %v", tun, err)
	default:
		t.Logf("%s not resolvable on this box: %v", tun, err)
	}
}
