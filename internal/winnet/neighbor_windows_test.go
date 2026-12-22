//go:build windows

package winnet

import (
	"testing"
	"unsafe"
)

// The OS writes MIB_IPNET_ROW2 in place; a drifted layout would make the
// returned state and MAC read from the wrong bytes.
func TestMibIpnetRow2Size(t *testing.T) {
	if got := unsafe.Sizeof(mibIpnetRow2{}); got != 88 {
		t.Fatalf("sizeof(MIB_IPNET_ROW2) = %d, want 88", got)
	}
	if got := unsafe.Offsetof(mibIpnetRow2{}.InterfaceLuid); got != 32 {
		t.Fatalf("offsetof(InterfaceLuid) = %d, want 32", got)
	}
	if got := unsafe.Offsetof(mibIpnetRow2{}.State); got != 76 {
		t.Fatalf("offsetof(State) = %d, want 76", got)
	}
	if got := unsafe.Offsetof(mibIpnetRow2{}.ReachabilityTime); got != 84 {
		t.Fatalf("offsetof(ReachabilityTime) = %d, want 84", got)
	}
}
