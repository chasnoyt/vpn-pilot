//go:build e2e_dnsprobe

// Live proof that pinning the interface defeats the DNS hijack (B112).
//
// Run against a real machine with the tunnel up:
//
//	$env:DNSPROBE_IFINDEX = '7'                        # the VPN client's adapter
//	$env:DNSPROBE_TARGETS = '192.0.2.52,192.0.2.53' # its internal DNS
//	go test -tags=e2e_dnsprobe -v -count=1 ./internal/dnsprobe/
//
// What it demonstrates:
//
//   - UNPINNED (ifIndex 0, i.e. the routing table decides), the canary — an
//     address reserved by RFC 5737 that cannot host a DNS server — ANSWERS.
//     That is sing-box's TUN hijacking port 53 for every destination. Every
//     reachability verdict built on such a probe is fiction.
//   - PINNED to the VPN adapter, the same canary stays SILENT: the packet left
//     through the adapter instead of the TUN, so nothing was there to answer it.
//     Only now does a reply from a real DNS server mean the server replied.
//
// The pinned-canary check is the hard assertion. The unpinned one is reported
// but not asserted: it only trips while a hijacking TUN client is running, and
// this test must not fail on a machine that has none.
package dnsprobe

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

const liveTimeout = 2 * time.Second

func liveIfIndex(t *testing.T) uint32 {
	t.Helper()
	raw := os.Getenv("DNSPROBE_IFINDEX")
	if raw == "" {
		t.Skip("set DNSPROBE_IFINDEX to the VPN adapter's ifIndex")
	}
	n, err := strconv.ParseUint(strings.TrimSpace(raw), 10, 32)
	if err != nil {
		t.Fatalf("DNSPROBE_IFINDEX=%q is not a number: %v", raw, err)
	}
	return uint32(n)
}

func TestLive_PinnedProbeDefeatsTheHijack(t *testing.T) {
	ifIndex := liveIfIndex(t)
	ctx := context.Background()

	unpinned, uerr := Query(ctx, CanaryIP, 0, liveTimeout)
	pinned, perr := Query(ctx, CanaryIP, ifIndex, liveTimeout)

	t.Logf("canary %s unpinned (routing table decides): answered=%v err=%v", CanaryIP, unpinned, uerr)
	t.Logf("canary %s pinned to ifIndex %d:            answered=%v err=%v", CanaryIP, ifIndex, pinned, perr)

	if unpinned {
		t.Logf("=> UNPINNED probe is HIJACKED: an address that cannot host a DNS server answered. " +
			"This is the bug — every reachability verdict from such a probe is fabricated.")
	} else {
		t.Logf("=> unpinned probe was not hijacked here (no TUN client intercepting port 53 right now)")
	}

	if pinned {
		t.Fatalf("PINNED probe was still hijacked: %s answered a DNS query even though the packet was "+
			"supposed to leave through ifIndex %d. The interface pin is not taking effect — check "+
			"setUnicastIF and the byte order of IP_UNICAST_IF.", CanaryIP, ifIndex)
	}
	t.Logf("=> PINNED probe is honest: the canary stayed silent, so a reply from a real server means the server replied")
}

func TestLive_PinnedProbeReachesTheRealServers(t *testing.T) {
	ifIndex := liveIfIndex(t)
	raw := os.Getenv("DNSPROBE_TARGETS")
	if raw == "" {
		t.Skip("set DNSPROBE_TARGETS to a comma-separated list of internal DNS servers")
	}
	ctx := context.Background()

	for _, ip := range strings.Split(raw, ",") {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		start := time.Now()
		ok, err := Query(ctx, ip, ifIndex, liveTimeout)
		t.Logf("%-16s pinned to ifIndex %d: answered=%-5v in %-8s err=%v",
			ip, ifIndex, ok, time.Since(start).Round(time.Millisecond), err)
	}
	t.Log("(no assertion: whether a given internal DNS server is alive right now is the very thing " +
		"this probe exists to report, not a property of the code)")
}

// TCP leg of the tunnel-health data-plane probe:
//
//	$env:DNSPROBE_IFINDEX='4'; $env:DNSPROBE_TCP='192.0.2.10:443'; go test -tags=e2e_dnsprobe -run TCP -v ./internal/dnsprobe/
//
// The canary (TEST-NET-1:443) must stay silent pinned — unpinned, the TUN
// completes the handshake itself.
func TestLive_PinnedTCPProbe(t *testing.T) {
	ifIndex := liveIfIndex(t)
	ctx := context.Background()
	canary := CanaryIP + ":443"
	pinned, perr := TCPAnswered(ctx, canary, ifIndex, liveTimeout)
	t.Logf("canary %s pinned to ifIndex %d: answered=%v err=%v", canary, ifIndex, pinned, perr)
	if pinned {
		t.Fatalf("pinned TCP canary answered — the pin is not taking effect")
	}
	for _, hp := range strings.Split(os.Getenv("DNSPROBE_TCP"), ",") {
		hp = strings.TrimSpace(hp)
		if hp == "" {
			continue
		}
		start := time.Now()
		ok, err := TCPAnswered(ctx, hp, ifIndex, liveTimeout)
		t.Logf("%-22s pinned to ifIndex %d: answered=%-5v in %-8s err=%v",
			hp, ifIndex, ok, time.Since(start).Round(time.Millisecond), err)
	}
}
