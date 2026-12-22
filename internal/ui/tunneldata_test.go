package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

// 2026-11-02: the card said "run up" for 8 hours while the tunnel carried
// nothing. A tunnel card's third line is now the data-plane verdict.
func TestClientCard_TunnelShowsDataPlaneVerdict(t *testing.T) {
	m := model{clientState: map[string]clientState{}}
	m.applyEvent(events.Event{Kind: events.TunnelDataChecked, TunnelData: events.TunnelDataStat{
		Client: "corp", Verdict: events.TunnelDataDead, Signals: "gw 198.51.100.1 no ARP reply · dns 192.0.2.53 silent",
	}})
	card := m.renderClientCard(ClientRow{Name: "corp", Type: "tunnel"}, 24, false)
	if !strings.Contains(card, "data") || !strings.Contains(card, "DEAD") {
		t.Fatalf("tunnel card must show the data verdict, got:\n%s", card)
	}
	if strings.Contains(card, "watch") {
		t.Fatalf("the watch mode moved to the inspector, got:\n%s", card)
	}

	unprobed := m.renderClientCard(ClientRow{Name: "other", Type: "tunnel"}, 24, false)
	if !strings.Contains(unprobed, "data") || strings.Contains(unprobed, "ok") {
		t.Fatalf("an unprobed tunnel must not claim ok, got:\n%s", unprobed)
	}

	proxy := m.renderClientCard(ClientRow{Name: "karing", Type: "proxy"}, 24, false)
	if !strings.Contains(proxy, "watch") {
		t.Fatalf("proxy cards keep their watch line, got:\n%s", proxy)
	}
}

func TestTunnelDataInspectorValue(t *testing.T) {
	now := time.Date(2026, 11, 2, 21, 40, 0, 0, time.UTC)
	got := tunnelDataInspectorValue(events.TunnelDataStat{
		Verdict: events.TunnelDataDead, Signals: "gw 198.51.100.1 no ARP reply", Recovery: "auto reconnect 1/3 at 21:33",
		Since: now.Add(-3 * time.Minute), At: now.Add(-20 * time.Second),
	}, now)
	for _, want := range []string{"DEAD 3m", "no ARP reply", "auto reconnect 1/3", "checked 20s ago"} {
		if !strings.Contains(got, want) {
			t.Errorf("inspector value %q misses %q", got, want)
		}
	}
	if got := tunnelDataInspectorValue(events.TunnelDataStat{}, now); !strings.HasPrefix(got, "not probed") {
		t.Errorf("empty stat = %q, want not probed", got)
	}
}

// Field-first: the alert copy says "tunnel", "DNS", "Up" — the keyword cascade
// sent it to "sing-box: DNS path fails after Pilot".
func TestRuntimeAttentionAlias_TunnelHealthIsAReconnect(t *testing.T) {
	dead := events.ConfigFinding{
		Level: cfgLevelWarn, Field: "tunnel-health:corp", Client: "corp",
		Message: `tunnel "corp" is Up but nothing crosses it (gw 198.51.100.1 no ARP reply · dns 192.0.2.53 silent)`,
	}
	if got := runtimeAttentionAlias(dead, "corp", true); got != "corp: tunnel carries no traffic — reconnect it [n]" {
		t.Fatalf("dead alias = %q", got)
	}
	stuck := dead
	stuck.Level = cfgLevelError
	if got := runtimeAttentionAlias(stuck, "corp", true); !strings.Contains(got, "still no traffic after auto reconnects") {
		t.Fatalf("exhausted alias = %q", got)
	}
	suspect := events.ConfigFinding{
		Level: cfgLevelWarn, Field: "tunnel-health:corp", Client: "corp",
		Message: `tunnel "corp" is Up but its DNS is unreachable — likely zombie state`,
	}
	got := runtimeAttentionAlias(suspect, "corp", true)
	if strings.Contains(strings.ToLower(got), "dns path fails after pilot") || !strings.Contains(got, "[n]") {
		t.Fatalf("suspect alias = %q, want the tunnel's own CTA", got)
	}
	if tab, client := runtimeAttentionNav(dead, "corp"); tab != tabDashboard || client != "corp" {
		t.Fatalf("nav = %v/%q, want the client's card so [n] targets it", tab, client)
	}
}
