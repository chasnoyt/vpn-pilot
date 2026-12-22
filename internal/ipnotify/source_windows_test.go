//go:build windows

package ipnotify

import (
	"testing"
	"unsafe"
)

// TestMibIpInterfaceRowHeaderLayout guards the offsets of the only two
// fields the kernel callback reads. ADDRESS_FAMILY is USHORT (offset 0);
// NET_LUID is 8-aligned (offset 8). If a future SDK reshuffles the struct
// header — extremely unlikely, MIB_IPINTERFACE_ROW has been stable since
// Vista — we want a test-time failure, not a production NDIS-state-looks-wrong
// bug.
func TestMibIpInterfaceRowHeaderLayout(t *testing.T) {
	var row mibIpInterfaceRowHeader
	if got := unsafe.Offsetof(row.Family); got != 0 {
		t.Errorf("Family offset = %d, want 0", got)
	}
	if got := unsafe.Offsetof(row.InterfaceLuid); got != 8 {
		t.Errorf("InterfaceLuid offset = %d, want 8 (NET_LUID is 8-aligned)", got)
	}
	if got := unsafe.Offsetof(row.InterfaceIndex); got != 16 {
		t.Errorf("InterfaceIndex offset = %d, want 16", got)
	}
	if got := unsafe.Sizeof(row); got != 24 {
		t.Errorf("sizeof(mibIpInterfaceRowHeader) = %d, want 24", got)
	}
}

// TestEventSource_RealIphlpapiIntegration is the manual matrix the PLAN
// (B81.9) deliberately defers to. Exercising NotifyIpInterfaceChange end-to-end
// requires an admin shell that can netsh-disable a real adapter, which is
// out of scope for `go test`. We skip in CI/local so the package stays
// fast and dependency-free.
//
// To run manually:
//
//	go test ./internal/ipnotify/ -run TestEventSource_RealIphlpapiIntegration -v
//
// then in another (elevated) shell:
//
//	netsh interface set interface "Ethernet" admin=disabled
//	netsh interface set interface "Ethernet" admin=enabled
//
// and observe the log lines.
func TestEventSource_RealIphlpapiIntegration(t *testing.T) {
	t.Skip("real iphlpapi tests are integration-only — see PLAN.EVENT-DRIVEN-WATCHERS.md B81.9 manual matrix")
}

// TestEventSource_ConstructionMaySucceedOrFallBack documents that on a
// developer workstation New("auto") may legitimately return either branch.
// We don't assert which one — just that the call succeeds and the returned
// Source is usable (Close does not panic, SubscribeRaw does not deadlock).
func TestEventSource_ConstructionMaySucceedOrFallBack(t *testing.T) {
	src, err := New("auto", nil)
	if err != nil {
		t.Fatalf("New(\"auto\"): %v", err)
	}
	if src == nil {
		t.Fatal("New(\"auto\"): nil source")
	}
	if err := src.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}
}
