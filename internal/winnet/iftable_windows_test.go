//go:build windows

package winnet

import (
	"testing"
	"unsafe"
)

// TestMibIfRow2Size guards against ABI drift. MIB_IF_ROW2 has been stable since
// Vista (1352 bytes on amd64); if a future SDK adds fields and the OS writes
// past our buffer, every row after the first becomes garbage. This catches
// that at test time instead of at production runtime as a counters-look-wrong
// bug.
func TestMibIfRow2Size(t *testing.T) {
	const wantSize = 1352
	got := unsafe.Sizeof(mibIfRow2{})
	if got != wantSize {
		t.Fatalf("sizeof(mibIfRow2) = %d, want %d (MIB_IF_ROW2 ABI drift?)", got, wantSize)
	}
}

func TestIfTable2_ReturnsAdapters(t *testing.T) {
	rows, err := IfTable2()
	if err != nil {
		t.Fatalf("IfTable2() error: %v", err)
	}
	if len(rows) == 0 {
		t.Fatal("IfTable2() returned no adapters; expected at least loopback")
	}
	for i, r := range rows {
		if r.IfIndex == 0 {
			t.Errorf("rows[%d].IfIndex == 0; every adapter should have a non-zero IfIndex", i)
		}
		if r.Alias == "" && r.Description == "" {
			t.Errorf("rows[%d]: both Alias and Description empty", i)
		}
	}
}
