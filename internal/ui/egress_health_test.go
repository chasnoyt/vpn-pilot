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

// Both findings carry "egress" in their Field, which the keyword branch read as
// the audit's "review unknown outbound endpoints": the header sent the user to a
// list that says nothing about IPv6 or the exit country.
func TestRuntimeAttention_LeakAndGeoMismatchNameTheirOwnAction(t *testing.T) {
	for field, want := range map[string]string{
		"egress.ipv6_leak":    "disable IPv6",
		"egress.geo_mismatch": "exit client",
	} {
		alert := events.ConfigFinding{Level: events.SevWarn, Field: field,
			Message:    "TUN has no IPv6 address — traffic is egressing direct",
			Suggestion: "the underlay DNS, route or tunnel may be down"}
		if got := runtimeAttentionAlias(alert, "sing-box", false); !strings.Contains(got, want) {
			t.Errorf("%s: header says %q, want its own action (%q)", field, got, want)
		}
	}
	audit := events.ConfigFinding{Level: events.SevWarn, Field: "runtime.egress.audit", Message: "unknown outbound endpoint"}
	if got := runtimeAttentionAlias(audit, "sing-box", false); !strings.Contains(got, "outbound endpoints") {
		t.Errorf("egress audit lost its action: %q", got)
	}
}
