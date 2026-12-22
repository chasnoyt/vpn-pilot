package routediag

import (
	"testing"
	"time"
)

func snapWithRoutes(routes ...Route) Snapshot {
	return Snapshot{DefaultRoutes: append([]Route{}, routes...)}
}

func TestTimeline_RecordsFirstSample(t *testing.T) {
	tl := Timeline{}
	now := time.Date(2026, 5, 9, 10, 0, 0, 0, time.UTC)
	added := tl.Record(snapWithRoutes(Route{
		DestinationPrefix: "0.0.0.0/0",
		InterfaceAlias:    "VPN Pilot (sing-box-tun)",
		InterfaceIndex:    42,
		RouteMetric:       1,
		InterfaceMetric:   2,
	}), now)
	if !added {
		t.Fatal("first sample must be recorded")
	}
	if tl.Len() != 1 {
		t.Errorf("Len = %d, want 1", tl.Len())
	}
	got := tl.Recent(5)
	if len(got) != 1 || got[0].InterfaceAlias != "VPN Pilot (sing-box-tun)" {
		t.Errorf("Recent = %+v", got)
	}
	if !got[0].At.Equal(now) {
		t.Errorf("At = %v, want %v", got[0].At, now)
	}
}

func TestTimeline_DropsRedundantSample(t *testing.T) {
	tl := Timeline{}
	r := Route{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "VPN Pilot", InterfaceIndex: 1, RouteMetric: 1, InterfaceMetric: 2}
	now := time.Date(2026, 5, 9, 10, 0, 0, 0, time.UTC)
	tl.Record(snapWithRoutes(r), now)
	if added := tl.Record(snapWithRoutes(r), now.Add(time.Second)); added {
		t.Errorf("identical snapshot must not consume a slot")
	}
	if tl.Len() != 1 {
		t.Errorf("Len = %d, want 1", tl.Len())
	}
}

func TestTimeline_RecordsTransition(t *testing.T) {
	tl := Timeline{}
	pilot := Route{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "VPN Pilot", InterfaceIndex: 1, RouteMetric: 1, InterfaceMetric: 2}
	competitor := Route{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Karing TUN", InterfaceIndex: 7, RouteMetric: 0, InterfaceMetric: 1}
	now := time.Date(2026, 5, 9, 10, 0, 0, 0, time.UTC)
	tl.Record(snapWithRoutes(pilot), now)
	tl.Record(snapWithRoutes(competitor), now.Add(2*time.Second))
	if tl.Len() != 2 {
		t.Errorf("Len = %d, want 2", tl.Len())
	}
	got := tl.Recent(2)
	if got[0].InterfaceAlias != "VPN Pilot" || got[1].InterfaceAlias != "Karing TUN" {
		t.Errorf("ordering wrong: %+v", got)
	}
}

func TestTimeline_PicksLowestMetric(t *testing.T) {
	tl := Timeline{}
	now := time.Now()
	tl.Record(snapWithRoutes(
		Route{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Slow", InterfaceIndex: 5, RouteMetric: 100, InterfaceMetric: 50},
		Route{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Fast", InterfaceIndex: 6, RouteMetric: 1, InterfaceMetric: 1},
	), now)
	got := tl.Recent(1)
	if len(got) != 1 || got[0].InterfaceAlias != "Fast" {
		t.Errorf("expected Fast (lowest metric), got %+v", got)
	}
}

func TestTimeline_IgnoresSnapshotsWithoutDefaultRoute(t *testing.T) {
	tl := Timeline{}
	if added := tl.Record(Snapshot{}, time.Now()); added {
		t.Errorf("empty snapshot should not record")
	}
	if added := tl.Record(snapWithRoutes(Route{DestinationPrefix: "::/0", InterfaceAlias: "v6"}), time.Now()); added {
		t.Errorf("ipv6-only snapshot should not record an IPv4 winner")
	}
}

func TestTimeline_RingBufferCaps(t *testing.T) {
	tl := Timeline{}
	now := time.Date(2026, 5, 9, 10, 0, 0, 0, time.UTC)
	for i := 0; i < TimelineCapacity+10; i++ {
		r := Route{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "If", InterfaceIndex: i, RouteMetric: i, InterfaceMetric: 0}
		tl.Record(snapWithRoutes(r), now.Add(time.Duration(i)*time.Second))
	}
	if tl.Len() != TimelineCapacity {
		t.Errorf("Len = %d, want %d (capped)", tl.Len(), TimelineCapacity)
	}
	got := tl.Recent(3)
	if len(got) != 3 {
		t.Fatalf("Recent(3) = %d entries", len(got))
	}
	if want := TimelineCapacity + 9; got[2].RouteMetric != want {
		t.Errorf("newest metric = %d, want %d", got[2].RouteMetric, want)
	}
}

func TestTimeline_RecentLimitedByLen(t *testing.T) {
	tl := Timeline{}
	tl.Record(snapWithRoutes(Route{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "A"}), time.Now())
	got := tl.Recent(10)
	if len(got) != 1 {
		t.Errorf("Recent should clamp to Len, got %d", len(got))
	}
}

func TestTimeline_Reset(t *testing.T) {
	tl := Timeline{}
	tl.Record(snapWithRoutes(Route{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "A"}), time.Now())
	tl.Reset()
	if tl.Len() != 0 {
		t.Errorf("Reset should empty the timeline, got Len=%d", tl.Len())
	}
	if !tl.Record(snapWithRoutes(Route{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "B"}), time.Now()) {
		t.Errorf("post-reset record failed")
	}
}
