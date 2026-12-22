//go:build windows

package winnet

import "testing"

func TestAdaptersAddresses_ReturnsAdapters(t *testing.T) {
	rows, err := AdaptersAddresses()
	if err != nil {
		t.Fatalf("AdaptersAddresses() error: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("AdaptersAddresses() returned no adapters; expected at least loopback")
	}
	hasLoopback := false
	for _, r := range rows {
		if r.IfIndex == 0 {
			t.Errorf("row %q: IfIndex == 0", r.Name)
		}
		// IF_TYPE_SOFTWARE_LOOPBACK = 24
		if r.IfType == 24 {
			hasLoopback = true
		}
	}
	if !hasLoopback {
		t.Errorf("no loopback adapter (IfType=24) in %d rows", len(rows))
	}
}
