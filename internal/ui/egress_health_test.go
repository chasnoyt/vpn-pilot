package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

// The Dashboard egress line is a status: identity or placeholder. Failing
// outbound connections are the "runtime.egress.failing" alert's job; the line
// never reads FAIL, whatever the tally holds (2026-10-04).
func TestEgressHealthLine_IsStatusOnlyEvenWithFailures(t *testing.T) {
	now := time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)
	m := model{
		egress: events.EgressInfo{IP: "203.0.113.9", CountryCode: "NL", At: now},
		egressFailures: []events.EgressFailureStat{
			{Host: "github.com", Cause: "timeout", Count: 9, Last: now},
		},
	}
	out := m.egressHealthLine(140)
	if strings.Contains(out, "FAIL") {
		t.Errorf("egress line reads FAIL: %q", out)
	}
	if !strings.Contains(out, "203.0.113.9") {
		t.Errorf("want the public-egress identity line, got %q", out)
	}
}

func TestEgressHealthLine_NoDataPlaceholder(t *testing.T) {
	out := egressHealthLineFor(events.EgressInfo{}, false, 120)
	if !strings.Contains(out, "no data yet") {
		t.Errorf("want placeholder for no data, got %q", out)
	}
}

// Field-first: the alarm's copy says DNS, proxy port and tunnel adapter, and
// each keyword branch would hand out its own (wrong) action.
func TestRuntimeAttention_EgressFailingIsFieldFirst(t *testing.T) {
	for _, msg := range []string{
		"DNS lookups failing: 4 names in the last 60s (timeouts), e.g. a.example",
		"Outbound connections failing: 5 hosts in the last 60s (tunnel adapter missing), e.g. 198.51.100.1:443",
		"Outbound connections failing: 3 hosts in the last 60s (proxy port refused), e.g. b.example",
	} {
		alert := events.ConfigFinding{Level: events.SevWarn, Field: "runtime.egress.failing", Message: msg,
			Suggestion: "check the DNS server these names resolve through (dns.servers[].via); trace one name with [t]"}
		if got := runtimeAttentionAlias(alert, "sing-box", false); got != attentionAlias(attentionAliasRuntimeEgressFailing) {
			t.Errorf("%q -> alias %q", msg, got)
		}
		if tab, _ := runtimeAttentionNav(alert, "sing-box"); tab != tabConnections {
			t.Errorf("%q -> nav tab %v, want Connections (the per-host panel)", msg, tab)
		}
	}
}
