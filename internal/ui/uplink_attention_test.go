package ui

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/events"
)

// The uplink chip is matched on its Field: its copy names VPN reconnects and
// a missing gateway, which the keyword branches would read as a client or
// DNS problem and send the user to the wrong panel.
func TestRuntimeAttentionAlias_UplinkOfflineIsFieldFirst(t *testing.T) {
	alert := events.ConfigFinding{
		Level:      events.SevWarn,
		Field:      events.FieldUplinkOffline,
		Message:    "No internet uplink since 13:48:06 — no adapter with an IPv4 default gateway; CLI reconnects and network probes are paused",
		Suggestion: "Reconnect Wi-Fi/Ethernet — paused VPN reconnects and checks resume on their own",
	}
	got := runtimeAttentionAlias(alert, "", false)
	if !strings.Contains(got, "reconnect Wi-Fi/Ethernet") {
		t.Fatalf("alias = %q, want the reconnect-the-uplink CTA", got)
	}
	for _, wrong := range []string{"TUN", "dns", "egress"} {
		if strings.Contains(strings.ToLower(got), strings.ToLower(wrong)) {
			t.Fatalf("alias %q fell into the %q keyword branch", got, wrong)
		}
	}
}
