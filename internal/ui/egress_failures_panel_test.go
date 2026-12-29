package ui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"singbox-watchdog/internal/events"
)

func TestRenderEgressFailures_EmptyIsHealthy(t *testing.T) {
	m := model{}
	out := m.renderEgressFailures(120)
	if !strings.Contains(out, "No outbound failures") {
		t.Errorf("empty panel should read healthy, got %q", out)
	}
}

func TestRenderEgressFailures_RowsAndSort(t *testing.T) {
	t0 := time.Date(2026, 6, 30, 11, 0, 0, 0, time.UTC)
	m := model{egressFailures: []events.EgressFailureStat{
		{Host: "www.google.com", Cause: "timeout", Via: "", Count: 2, First: t0, Last: t0.Add(30 * time.Second)},
		{Host: "github.com", Cause: "underlay-down", Via: "karing", Count: 5, First: t0, Last: t0.Add(time.Minute)},
	}}
	out := m.renderEgressFailures(120)
	for _, want := range []string{"github.com", "karing", "underlay-down", "www.google.com", "timeout"} {
		if !strings.Contains(out, want) {
			t.Errorf("panel missing %q:\n%s", want, out)
		}
	}
	// github (5 hits) must sort above google (2 hits) regardless of input order.
	if strings.Index(out, "github.com") > strings.Index(out, "www.google.com") {
		t.Errorf("rows should sort by hits desc (github above google):\n%s", out)
	}
}

func TestRenderEgressFailures_Overflow(t *testing.T) {
	t0 := time.Date(2026, 6, 30, 11, 0, 0, 0, time.UTC)
	var stats []events.EgressFailureStat
	for i := 0; i < egressFailuresLimit+2; i++ {
		stats = append(stats, events.EgressFailureStat{
			Host:  fmt.Sprintf("h%02d.example.com", i),
			Cause: "timeout",
			Count: 100 - i, // descending so order is deterministic
			First: t0,
			Last:  t0,
		})
	}
	out := model{egressFailures: stats}.renderEgressFailures(120)
	if !strings.Contains(out, "more host(s)") {
		t.Errorf("expected overflow indicator with %d rows:\n%s", len(stats), out)
	}
}

// 300 failures a second for ten minutes is a six-digit count; it filled its
// column and ran into the time: "12840020:35:55".
func TestFailurePanels_LargeCountKeepsItsColumn(t *testing.T) {
	at := time.Date(2026, 6, 30, 20, 35, 55, 0, time.Local)
	for count, want := range map[int]string{7: "7 ", 99999: "99999 ", 128400: "128k ", 2500000: "2500k "} {
		m := model{
			egressFailures:      []events.EgressFailureStat{{Host: "a.example", Cause: "timeout", Count: count, First: at, Last: at}},
			handshakeMismatches: []events.ProxyHandshakeStat{{Tag: "http-bridge", Peer: "203.0.113.5", Label: "TLS", Count: count, First: at, Last: at}},
		}
		for name, out := range map[string]string{"egress": m.renderEgressFailures(100), "handshake": m.renderSysProxyHandshakeErrors(100)} {
			row := ""
			for _, line := range strings.Split(ansi.Strip(out), "\n") {
				if strings.Contains(line, "20:35:55") {
					row = line
				}
			}
			before, _, _ := strings.Cut(row, "20:35:55")
			if !strings.HasSuffix(strings.TrimRight(before, " ")+" ", " "+want) || !strings.HasSuffix(before, " ") {
				t.Errorf("%s, %d hits: row %q, want the count as %q apart from the time", name, count, row, want)
			}
		}
	}
}
