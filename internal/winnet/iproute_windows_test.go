//go:build windows

package winnet

import (
	"testing"
	"unsafe"
)

// TestMibIpinterfaceRowSize guards the MIB_IPINTERFACE_ROW layout. Drift here
// makes every row after the first read garbage memory at the wrong offsets.
func TestMibIpinterfaceRowSize(t *testing.T) {
	const wantSize = 168
	got := unsafe.Sizeof(mibIpinterfaceRow{})
	if got != wantSize {
		t.Fatalf("sizeof(mibIpinterfaceRow) = %d, want %d (MIB_IPINTERFACE_ROW ABI drift?)", got, wantSize)
	}
}

func TestIPForwardTable_HasRoutes(t *testing.T) {
	rows, err := IPForwardTable()
	if err != nil {
		t.Fatalf("IPForwardTable() error: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("IPForwardTable() returned no routes; expected at least loopback")
	}
	for i, r := range rows {
		if r.InterfaceIndex == 0 {
			t.Errorf("rows[%d]: InterfaceIndex == 0", i)
		}
		if r.DestinationPrefix == "" {
			t.Errorf("rows[%d]: empty DestinationPrefix", i)
		}
	}
}

func TestIPInterfaceTable_HasV4AndV6(t *testing.T) {
	rows, err := IPInterfaceTable()
	if err != nil {
		t.Fatalf("IPInterfaceTable() error: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("IPInterfaceTable() returned no interfaces; expected at least loopback v4+v6")
	}
	hasV4, hasV6 := false, false
	for _, r := range rows {
		if r.AddressFamily == "IPv4" {
			hasV4 = true
		}
		if r.AddressFamily == "IPv6" {
			hasV6 = true
		}
	}
	if !hasV4 {
		t.Error("no IPv4 interface rows")
	}
	if !hasV6 {
		t.Error("no IPv6 interface rows")
	}
}
