package ui

import (
	"testing"

	"singbox-watchdog/internal/events"
)

// The finding's copy names pwsh, kernel and driver; Field-first keeps every
// keyword branch (TUN, DNS, egress, client) off it.
func TestRuntimeAttentionAlias_HelperAbandonedIsFieldFirst(t *testing.T) {
	alert := events.ConfigFinding{
		Level:      events.SevError,
		Field:      "runtime.host.process_abandoned",
		Message:    "pwsh.exe (pid 33612) did not exit 7s after it was killed — the host kernel or a driver holds it; the pilot gave up waiting and carries on",
		Suggestion: "Reboot Windows when convenient — until then helper commands may keep hanging (check the nonpaged pool in Task Manager)",
	}
	want := attentionAliasText[attentionAliasRuntimeHelperAbandoned]
	if got := runtimeAttentionAlias(alert, "", false); got != want {
		t.Fatalf("alias = %q, want %q", got, want)
	}
	if got := runtimeAttentionAlias(alert, "corp-vpn", true); got != want {
		t.Fatalf("alias with a target = %q, want %q", got, want)
	}
	if tab, client := runtimeAttentionNav(alert, ""); tab != tabDashboard || client != "" {
		t.Fatalf("nav = %v,%q, want dashboard without a client", tab, client)
	}
}
