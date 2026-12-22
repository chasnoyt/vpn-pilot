//go:build e2e_uplink && windows

package uplink

// Live check against the real host: go test -tags=e2e_uplink -v ./internal/uplink/
//
// Expects a working uplink. Proves two things the unit tests cannot: the
// production tables find it, and the pinned probe is honest — it reaches a
// public anycast address and stays silent towards TEST-NET-1, which sing-box's
// TUN would "accept" if the pin did not take effect.

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestLive_UplinkAndPinnedProbe(t *testing.T) {
	m := New(Options{Mode: ModeFull, Exclude: strings.Split(os.Getenv("UPLINK_EXCLUDE"), ",")})
	rows, routes, err := m.opts.Tables()
	if err != nil {
		t.Fatalf("tables: %v", err)
	}
	link := FindLink(rows, routes, m.opts.Exclude)
	if !link.Present {
		t.Fatalf("no uplink found in %d interfaces / %d routes", len(rows), len(routes))
	}
	t.Logf("uplink: %s (ifIndex %d)", describeLink(link), link.IfIndex)

	ctx := context.Background()
	for _, target := range DefaultTargets {
		start := time.Now()
		err := dialPinned(ctx, link.IfIndex, target, 2*time.Second)
		t.Logf("pinned %s -> err=%v in %s", target, err, time.Since(start).Round(time.Millisecond))
	}
	if reached, ran := m.probeRound(ctx, link); !ran || !reached {
		t.Fatalf("probe round: reached=%v ran=%v", reached, ran)
	}
	if err := dialPinned(ctx, link.IfIndex, "192.0.2.1:443", 2*time.Second); err == nil {
		t.Fatal("pinned dial to TEST-NET-1 connected: the pin is not taking effect (TUN answered)")
	}
	m.evaluate(ctx, true)
	t.Logf("verdict: %+v", m.Verdict())
}
