package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

func TestRenderDirectEgressLine_ZeroSkipped(t *testing.T) {
	if got := renderDirectEgressLine(events.DirectEgressInfo{}, 120); got != "" {
		t.Fatalf("zero info must render empty, got %q", got)
	}
}

func TestDirectEgressLineBody_Alive(t *testing.T) {
	info := events.DirectEgressInfo{
		Host:  "www.gstatic.com:443",
		DNSOK: true,
		TCPOK: true,
		At:    time.Now(),
	}
	got := directEgressLineBody(info)
	if !strings.Contains(got, "Direct egress: OK") {
		t.Fatalf("alive body missing OK marker: %q", got)
	}
	if strings.Contains(got, "DEAD") {
		t.Fatalf("alive body must not read DEAD: %q", got)
	}
}

func TestDirectEgressLineBody_DeadNamesCauseAndCanary(t *testing.T) {
	info := events.DirectEgressInfo{
		Host:  "www.gstatic.com:443",
		DNSOK: false,
		TCPOK: false,
		Cause: "dns-timeout",
		Err:   "lookup www.gstatic.com: i/o timeout",
		At:    time.Now(),
	}
	got := directEgressLineBody(info)
	for _, want := range []string{"DEAD", "dns-timeout", "HTTP(S)_PROXY", "www.gstatic.com:443"} {
		if !strings.Contains(got, want) {
			t.Fatalf("dead body missing %q: %q", want, got)
		}
	}
}

func TestDirectEgressLineBody_StaleAgeSuffix(t *testing.T) {
	info := events.DirectEgressInfo{
		Host:  "www.gstatic.com:443",
		DNSOK: true,
		TCPOK: true,
		At:    time.Now().Add(-20 * time.Minute),
	}
	if got := directEgressLineBody(info); !strings.Contains(got, "ago") {
		t.Fatalf("stale result must carry an age suffix: %q", got)
	}
}
