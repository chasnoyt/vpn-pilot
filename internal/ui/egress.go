package ui

import (
	"fmt"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// renderEgressLine produces a styled, width-bounded one-liner describing the
// public-IP / country / ASN as observed from the watchdog process. Used in
// the Owner snapshot section. Returns "" when egress visibility is disabled
// in the active config and there is no data yet (caller skips the append).
//
// Styling:
//   - successful lookup, no leak signal → green
//   - successful lookup, IPv6 leak signal → red
//   - lookup error → yellow
func renderEgressLine(info events.EgressInfo, ipv6Configured bool, width int) string {
	if info.IP == "" && info.IP6 == "" && info.Err == "" && info.At.IsZero() {
		return ""
	}
	maxW := maxInt(16, width-4)
	body := egressLineBody(info, ipv6Configured)
	if info.Err != "" && info.IP == "" {
		return lvlWarnStyle.Render(truncateTail(body, maxW))
	}
	if info.IP6 != "" && !ipv6Configured {
		return lvlErrStyle.Render(truncateTail(body, maxW))
	}
	return stStyleOK.Render(truncateTail(body, maxW))
}

// egressLineBody is the raw text without styling. Split out so tests can
// assert the body without going through lipgloss.
func egressLineBody(info events.EgressInfo, ipv6Configured bool) string {
	if info.IP == "" && info.Err != "" {
		return "Egress: lookup error: " + info.Err
	}
	parts := []string{}
	if info.IP != "" {
		parts = append(parts, info.IP)
	}
	if info.Org != "" {
		parts = append(parts, info.Org)
	}
	if info.CountryCode != "" {
		parts = append(parts, info.CountryCode)
	}
	leakTag := ""
	if info.IP6 != "" {
		if ipv6Configured {
			leakTag = " (v6: " + info.IP6 + ")"
		} else {
			leakTag = " ⚠ IPv6 LEAK: " + info.IP6
		}
	}
	if len(parts) == 0 {
		return "Egress: (no data yet)" + leakTag
	}
	return "Egress: " + strings.Join(parts, " - ") + leakTag + egressAgeSuffix(info.At)
}

func egressAgeSuffix(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	age := time.Since(at)
	switch {
	case age < 0:
		return ""
	case age < 90*time.Second:
		return ""
	case age < 10*time.Minute:
		return fmt.Sprintf("  · %ds ago", int(age.Seconds()))
	default:
		return fmt.Sprintf("  · %dm ago", int(age.Minutes()))
	}
}

// egressHealthLine is the Dashboard's egress status: the public-IP identity
// line (green / IPv6-leak red / lookup-error yellow) or a dim placeholder.
//
// It is a status, not an alert. Failing outbound connections used to turn it
// red here ("Egress: FAIL — <cause>") — derived per frame, never logged,
// absent in --headless, and a second symptom channel next to the
// "runtime.singbox.dns" chip fed by the same lines. Since 2026-10-04 they are
// one runtime alert, "runtime.egress.failing" (orchestrator/egress_alarm.go),
// in the attention queue; per-host detail stays in the Connections panel.
func (m model) egressHealthLine(width int) string {
	return egressHealthLineFor(m.egress, expectIPv6InTun(m.cfg), width)
}

func egressHealthLineFor(eg events.EgressInfo, ipv6Configured bool, width int) string {
	if line := renderEgressLine(eg, ipv6Configured, width); line != "" {
		return line
	}
	return dimStyle.Render(truncateTail("Egress: (no data yet)", maxInt(16, width-4)))
}

// renderDirectEgressLine is the Dashboard's "what happens to an app that
// ignores the proxy" line, fed by the periodic direct-egress canary probe
// (events.DirectEgressChecked). It names the machine property behind the
// B114/pxpipe symptom class: on a proxy-only stack an app that does not honour
// HTTP(S)_PROXY has no egress at all and fails with opaque per-app DNS
// timeouts. Returns "" when the probe is disabled or has not reported yet
// (caller skips the append), keeping the Dashboard compact by default.
func renderDirectEgressLine(info events.DirectEgressInfo, width int) string {
	if info.IsZero() {
		return ""
	}
	maxW := maxInt(16, width-4)
	body := directEgressLineBody(info)
	if info.Alive() {
		return dimStyle.Render(truncateTail(body, maxW))
	}
	return lvlErrStyle.Render(truncateTail(body, maxW))
}

// directEgressLineBody is the raw text without styling. Split out so tests
// can assert the body without going through lipgloss.
func directEgressLineBody(info events.DirectEgressInfo) string {
	if info.Alive() {
		return "Direct egress: OK — unproxied apps reach the internet" + egressAgeSuffix(info.At)
	}
	body := "Direct egress: DEAD (" + info.Cause + ") — apps ignoring HTTP(S)_PROXY hang"
	if info.Host != "" {
		body += "  · canary " + info.Host
	}
	return body + egressAgeSuffix(info.At)
}

// expectIPv6InTun mirrors orchestrator.expectIPv6InTun for the UI side: did
// the user wire IPv6 into sing-box's TUN inbound? Currently sing-box auto
// generator does not emit IPv6 by default; only an override or a manual JSON
// can opt in. The check is best-effort: a positive answer suppresses the
// IPv6 leak indicator on a benign IPv6 address visible through TUN.
func expectIPv6InTun(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	for _, in := range cfg.SingBox.Overrides.ExtraInbounds {
		if t, _ := in["type"].(string); t == "tun" {
			if v, ok := in["inet6_address"]; ok && v != nil && fmt.Sprint(v) != "" {
				return true
			}
		}
	}
	return false
}
