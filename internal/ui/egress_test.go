package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

func TestEgressLineBody_normal(t *testing.T) {
	info := events.EgressInfo{
		IP: "203.0.113.45", Org: "Hetzner Online GmbH", CountryCode: "DE", ASN: "AS24940",
		At: time.Now(),
	}
	got := egressLineBody(info, false)
	want := "Egress: 203.0.113.45 - Hetzner Online GmbH - DE"
	if got != want {
		t.Errorf("egressLineBody() = %q, want %q", got, want)
	}
}

func TestEgressLineBody_v6Leak(t *testing.T) {
	info := events.EgressInfo{
		IP: "203.0.113.45", IP6: "2001:db8::1", CountryCode: "DE",
	}
	got := egressLineBody(info, false)
	if !strings.Contains(got, "IPv6 LEAK") {
		t.Errorf("expected leak tag in %q", got)
	}
	if !strings.Contains(got, "2001:db8::1") {
		t.Errorf("expected leaked v6 address in %q", got)
	}
}

func TestEgressLineBody_v6Configured(t *testing.T) {
	info := events.EgressInfo{
		IP: "203.0.113.45", IP6: "2001:db8::1", CountryCode: "DE",
	}
	got := egressLineBody(info, true)
	if strings.Contains(got, "LEAK") {
		t.Errorf("did NOT expect leak tag when v6 configured: %q", got)
	}
	if !strings.Contains(got, "(v6: 2001:db8::1)") {
		t.Errorf("expected benign v6 annotation in %q", got)
	}
}

func TestEgressLineBody_lookupError(t *testing.T) {
	info := events.EgressInfo{Err: "context deadline exceeded"}
	got := egressLineBody(info, false)
	if !strings.HasPrefix(got, "Egress: lookup error:") {
		t.Errorf("egressLineBody() error case = %q", got)
	}
}

func TestRenderEgressLine_emptySkipped(t *testing.T) {
	got := renderEgressLine(events.EgressInfo{}, false, 80)
	if got != "" {
		t.Errorf("expected empty render for zero info, got %q", got)
	}
}

func TestEgressAgeSuffix_thresholds(t *testing.T) {
	now := time.Now()
	if s := egressAgeSuffix(now); s != "" {
		t.Errorf("fresh stamp should have no suffix, got %q", s)
	}
	if s := egressAgeSuffix(now.Add(-2 * time.Minute)); !strings.Contains(s, "s ago") {
		t.Errorf("2-minute-old stamp should show seconds suffix, got %q", s)
	}
	if s := egressAgeSuffix(now.Add(-30 * time.Minute)); !strings.Contains(s, "m ago") {
		t.Errorf("30-minute-old stamp should show minutes suffix, got %q", s)
	}
	if s := egressAgeSuffix(time.Time{}); s != "" {
		t.Errorf("zero stamp should have no suffix, got %q", s)
	}
}

func TestExpectIPv6InTun(t *testing.T) {
	if expectIPv6InTun(nil) {
		t.Errorf("nil cfg should report no v6")
	}
	cfg := &config.Config{}
	if expectIPv6InTun(cfg) {
		t.Errorf("empty cfg should report no v6")
	}
	cfg.SingBox.Overrides.ExtraInbounds = []map[string]any{
		{"type": "tun", "inet6_address": "fdfe:dcba:9876::1/126"},
	}
	if !expectIPv6InTun(cfg) {
		t.Errorf("cfg with TUN inet6_address override should report v6 configured")
	}
}
