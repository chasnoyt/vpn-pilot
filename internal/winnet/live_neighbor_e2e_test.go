//go:build windows && e2e_winnet

package winnet

import (
	"os"
	"strconv"
	"testing"
)

// Live check of the tunnel-health gateway signal on a real adapter:
//
//	$env:WINNET_IFINDEX='4'; go test -tags=e2e_winnet -run TestLive_ResolveAdapterGateway -v ./internal/winnet/
//
// A working Cisco session answers with 00-11-22-33-44-55; a stuck one leaves
// the entry incomplete.
func TestLive_ResolveAdapterGateway(t *testing.T) {
	raw := os.Getenv("WINNET_IFINDEX")
	if raw == "" {
		t.Skip("set WINNET_IFINDEX to the adapter under test")
	}
	idx, err := strconv.Atoi(raw)
	if err != nil {
		t.Fatalf("WINNET_IFINDEX: %v", err)
	}
	routes, err := IPForwardTable()
	if err != nil {
		t.Fatalf("route table: %v", err)
	}
	gw, ok := InterfaceGatewayV4(routes, uint32(idx))
	if !ok {
		t.Skipf("ifIndex %d has no IPv4 next hop", idx)
	}
	n, err := ResolveNeighbor(uint32(idx), gw)
	t.Logf("gateway %s on ifIndex %d: mac=%q state=%s resolved=%v err=%v", gw, idx, n.MAC, n.State, n.Resolved(), err)
}
