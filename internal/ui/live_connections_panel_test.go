package ui

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/probe"
)

func TestLiveConnectionGroups_AggregatesByHost(t *testing.T) {
	// 4 connections to api.anthropic.com from the same process + 1 connection
	// to api.github.com should collapse into 2 rows: 4 connections and 1 connection.
	snap := probe.ClashSnapshot{Connections: []probe.ClashConn{
		{Process: "app.exe", Host: "api.anthropic.com", DstPort: "443", Chains: []string{"karing"}, Upload: 1000, Download: 200},
		{Process: "app.exe", Host: "api.anthropic.com", DstPort: "443", Chains: []string{"karing"}, Upload: 2000, Download: 300},
		{Process: "app.exe", Host: "api.anthropic.com", DstPort: "443", Chains: []string{"karing"}, Upload: 500, Download: 100},
		{Process: "app.exe", Host: "api.anthropic.com", DstPort: "443", Chains: []string{"karing"}, Upload: 1, Download: 1},
		{Process: "Code.exe", Host: "api.github.com", DstPort: "443", Chains: []string{"karing"}, Upload: 50, Download: 80},
	}}
	got := liveConnectionGroups(snap, 20)
	if len(got) != 2 {
		t.Fatalf("expected 2 groups, got %d (%+v)", len(got), got)
	}

	// Sort: the busier host first (4 conns > 1 conn).
	g := got[0]
	if g.Host != "api.anthropic.com:443" {
		t.Errorf("group[0].Host = %q, want api.anthropic.com:443", g.Host)
	}
	if g.Count != 4 {
		t.Errorf("group[0].Count = %d, want 4", g.Count)
	}
	if g.TotalUp != 3501 || g.TotalDown != 601 {
		t.Errorf("group[0] totals up=%d down=%d, want up=3501 down=601", g.TotalUp, g.TotalDown)
	}
	if g.Process != "app.exe" {
		t.Errorf("group[0].Process = %q, want app.exe", g.Process)
	}
	if g.Outbound != "karing" {
		t.Errorf("group[0].Outbound = %q, want karing", g.Outbound)
	}

	if got[1].Host != "api.github.com:443" || got[1].Count != 1 {
		t.Errorf("group[1] = %+v, want api.github.com:443 count=1", got[1])
	}
}

func TestLiveConnectionGroups_SortsByCountThenTotalBytes(t *testing.T) {
	// Two groups with EQUAL connection count → secondary sort by total bytes.
	snap := probe.ClashSnapshot{Connections: []probe.ClashConn{
		// "low.example" — 2 connections, tiny bytes
		{Host: "low.example", Chains: []string{"karing"}, Upload: 1, Download: 1},
		{Host: "low.example", Chains: []string{"karing"}, Upload: 1, Download: 1},
		// "high.example" — 2 connections, big bytes
		{Host: "high.example", Chains: []string{"karing"}, Upload: 10_000_000, Download: 5_000_000},
		{Host: "high.example", Chains: []string{"karing"}, Upload: 1_000_000, Download: 500_000},
	}}
	got := liveConnectionGroups(snap, 10)
	if len(got) != 2 {
		t.Fatalf("expected 2 groups, got %d", len(got))
	}
	if got[0].Host != "high.example" {
		t.Errorf("with equal counts, high-traffic host should sort first; got %q", got[0].Host)
	}
}

func TestLiveConnectionGroups_CaseInsensitiveHost(t *testing.T) {
	// Some sing-box rule actions may upper-case or lower-case host metadata
	// depending on the rule. Group must merge by case-folded host.
	snap := probe.ClashSnapshot{Connections: []probe.ClashConn{
		{Host: "API.Anthropic.Com", DstPort: "443", Chains: []string{"karing"}, Upload: 1, Download: 1},
		{Host: "api.anthropic.com", DstPort: "443", Chains: []string{"karing"}, Upload: 1, Download: 1},
	}}
	got := liveConnectionGroups(snap, 10)
	if len(got) != 1 {
		t.Fatalf("case variants of same host must merge into one group, got %d", len(got))
	}
	if got[0].Count != 2 {
		t.Errorf("merged count = %d, want 2", got[0].Count)
	}
}

func TestLiveConnectionGroups_PrefersFirstNonEmptyRule(t *testing.T) {
	// First connection in a burst can land before the route engine has
	// tagged it with a rule; later connections must surface the rule.
	snap := probe.ClashSnapshot{Connections: []probe.ClashConn{
		{Host: "api.anthropic.com", DstPort: "443", Chains: []string{"karing"}, Upload: 100, Download: 100},
		{Host: "api.anthropic.com", DstPort: "443", Rule: "domain_suffix", RulePayload: ".anthropic.com", Chains: []string{"karing"}, Upload: 50, Download: 50},
	}}
	got := liveConnectionGroups(snap, 10)
	if len(got) != 1 || got[0].Rule != ".anthropic.com" {
		t.Errorf("Rule fallback failed: got %+v", got)
	}
}

func TestLiveConnectionGroups_PrefersFirstNonEmptyProcess(t *testing.T) {
	// First connection has no Process (kernel hasn't populated yet), later
	// observations do. Group must surface the populated value.
	snap := probe.ClashSnapshot{Connections: []probe.ClashConn{
		{Host: "api.anthropic.com", DstPort: "443", Process: "", Chains: []string{"karing"}, Upload: 100, Download: 100},
		{Host: "api.anthropic.com", DstPort: "443", Process: "app.exe", Chains: []string{"karing"}, Upload: 50, Download: 50},
	}}
	got := liveConnectionGroups(snap, 10)
	if len(got) != 1 || got[0].Process != "app.exe" {
		t.Errorf("Process fallback failed: got %+v", got)
	}
}

func TestLiveConnectionsDroppedCount_AccountsForGroupedConnections(t *testing.T) {
	// 5 total connections, panel limit shows top 1 group (4 conns) → dropped = 1.
	snap := probe.ClashSnapshot{Connections: []probe.ClashConn{
		{Host: "a.com", Chains: []string{"karing"}, Upload: 100, Download: 0},
		{Host: "a.com", Chains: []string{"karing"}, Upload: 200, Download: 0},
		{Host: "a.com", Chains: []string{"karing"}, Upload: 300, Download: 0},
		{Host: "a.com", Chains: []string{"karing"}, Upload: 400, Download: 0},
		{Host: "b.com", Chains: []string{"karing"}, Upload: 50, Download: 0},
	}}
	groups := liveConnectionGroups(snap, 1) // limit to 1 group → "a.com"
	if dropped := liveConnectionsDroppedCount(snap, groups); dropped != 1 {
		t.Errorf("dropped count should reflect connection count, not group count; got %d, want 1", dropped)
	}
}

func TestLiveConnectionGroups_RespectsLimit(t *testing.T) {
	snap := probe.ClashSnapshot{Connections: []probe.ClashConn{
		{Host: "a", Chains: []string{"k"}, Upload: 1, Download: 1},
		{Host: "b", Chains: []string{"k"}, Upload: 1, Download: 1},
		{Host: "c", Chains: []string{"k"}, Upload: 1, Download: 1},
	}}
	got := liveConnectionGroups(snap, 2)
	if len(got) != 2 {
		t.Fatalf("limit not honored, got %d groups", len(got))
	}
}

func TestFormatLiveConnectionsTail_AlwaysNonEmptyForFixedHeight(t *testing.T) {
	// Reserved-row contract: tail must NEVER be empty so the panel keeps a
	// stable vertical footprint of liveConnectionsPanelLimit+1 lines. Pin
	// each state explicitly so a future refactor that returns "" on the
	// "all shown" path is caught.
	cases := []struct {
		name              string
		dropped           int
		totalConnections  int
		wantContainsAny   []string
	}{
		{name: "overflow", dropped: 5, totalConnections: 17, wantContainsAny: []string{"more"}},
		{name: "1 overflow", dropped: 1, totalConnections: 13, wantContainsAny: []string{"more"}},
		{name: "all shown plural", dropped: 0, totalConnections: 8, wantContainsAny: []string{"all 8", "shown"}},
		{name: "all shown single", dropped: 0, totalConnections: 1, wantContainsAny: []string{"1 connection"}},
		{name: "zero connections", dropped: 0, totalConnections: 0, wantContainsAny: []string{"no active"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatLiveConnectionsTail(tc.dropped, tc.totalConnections)
			if strings.TrimSpace(got) == "" {
				t.Fatalf("tail must never be empty (reserved row); got %q", got)
			}
			for _, want := range tc.wantContainsAny {
				if strings.Contains(got, want) {
					return
				}
			}
			t.Errorf("tail %q does not match any of %v", got, tc.wantContainsAny)
		})
	}
}

func TestLiveConnectionsPanelLimit_IsTwelve(t *testing.T) {
	// Hard-pin the row limit so changing it is an explicit, reviewed edit.
	// Twelve matches the layout the user requested (12 rows + 1 reserved
	// tail = 13 lines of panel content).
	if liveConnectionsPanelLimit != 12 {
		t.Errorf("liveConnectionsPanelLimit = %d, want 12 (panel sizing contract)", liveConnectionsPanelLimit)
	}
}

func TestLiveConnectionGroups_EmptyInputReturnsNil(t *testing.T) {
	if got := liveConnectionGroups(probe.ClashSnapshot{}, 20); got != nil {
		t.Errorf("empty snapshot should return nil, got %+v", got)
	}
}
