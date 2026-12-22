package tunnelhealth

import (
	"context"
	"testing"

	"singbox-watchdog/internal/events"
)

// No uplink: the probe stops before its PowerShell queries and leaves the
// alert state alone.
func TestProbeOnce_SkipsWithoutUplink(t *testing.T) {
	g, _, stub := newGuard(t, func(string) (string, error) { return "Up|7", nil })
	g.SetOfflineGate(func() bool { return true })
	g.probeOnce(context.Background(), events.NewBus(), TunnelClient{Name: "ac-corp", Adapter: "Ethernet 2"})
	if n := len(stub.calls); n != 0 {
		t.Fatalf("offline probe still ran %d PowerShell/probe calls: %v", n, stub.calls)
	}

	g.SetOfflineGate(func() bool { return false })
	g.probeOnce(context.Background(), events.NewBus(), TunnelClient{Name: "ac-corp", Adapter: "Ethernet 2"})
	if len(stub.calls) == 0 {
		t.Fatal("online probe did not query the adapter")
	}
}
