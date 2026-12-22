package ui

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/events"
)

func egressBridgeAlert(level events.Severity) events.ConfigFinding {
	return events.ConfigFinding{
		Level:   level,
		Field:   "runtime.egress_bridge.fail_closed",
		Message: "egress bridge 127.0.0.1:18080 refused 62 consumer request(s) in the last 2s (12 distinct target(s), latest api.anthropic.com:443) — sing-box 127.0.0.1:18082 did not answer a CONNECT within the 3s hold, so every one of those requests got 502",
		Suggestion: "check sing-box and the underlay behind it — the bridge fails closed by design, so consumers on 127.0.0.1:18080 get 502 rather than leaking around the tunnel",
	}
}

// The finding's own copy contains "egress", which the generic keyword branch
// reads as an outbound-endpoint problem and answers with the Egress panel CTA.
// The supervisor's consumer-facing listener is a different incident with a
// different action, so the Field check has to win (.claude/rules/ui-attention.md).
func TestRuntimeAttentionAlias_EgressBridgeIsNotAnOutboundEndpointProblem(t *testing.T) {
	got := runtimeAttentionAlias(egressBridgeAlert(cfgLevelWarn), "", false)
	if got != "egress bridge: check sing-box — it is refusing requests" {
		t.Fatalf("alias = %q, want the fail-closed CTA", got)
	}
	if strings.Contains(strings.ToLower(got), "endpoint") {
		t.Fatalf("alias = %q, want no outbound-endpoint advice", got)
	}
}

// Escalation has to reach the header chip, otherwise "dropping some requests"
// and "dropping all of them" read identically at the only surface the user
// looks at by default.
func TestRuntimeAttentionAlias_EgressBridgeBlackoutEscalatesCTA(t *testing.T) {
	warn := runtimeAttentionAlias(egressBridgeAlert(cfgLevelWarn), "", false)
	blackout := runtimeAttentionAlias(egressBridgeAlert(cfgLevelError), "", false)
	if warn == blackout {
		t.Fatalf("warn and blackout produced the same alias %q", warn)
	}
	if blackout != "egress bridge: restart sing-box — it refuses every request" {
		t.Fatalf("blackout alias = %q", blackout)
	}
}

// A client name must not leak into the alias: the bridge is the watchdog's own
// listener, and naming a VPN client here would point the user at the wrong box.
func TestRuntimeAttentionAlias_EgressBridgeIgnoresTarget(t *testing.T) {
	got := runtimeAttentionAlias(egressBridgeAlert(cfgLevelWarn), "karing", false)
	if strings.Contains(got, "karing") {
		t.Fatalf("alias = %q, want no client name", got)
	}
}
