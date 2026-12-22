package ui

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/events"
)

// The TUN TCP-plane finding's copy is full of "TUN" and "port"; without the
// Field-first branch the keyword cascade answers "turn off TUN; keep proxy ON"
// — advice that would disable the exact adapter under diagnosis. The workable
// action is routing around the dead plane, not switching anything off.
func TestRuntimeAttentionAlias_TUNTCPPlaneIsNotAProxyClientTUN(t *testing.T) {
	alert := events.ConfigFinding{
		Level:      cfgLevelWarn,
		Field:      "runtime.tun.tcp_plane",
		Message:    `sing-box TUN "singbox-master-tun" answers UDP at 172.19.0.2:53 in-process but TCP to the same address never connects (no answer) — applications that dial TCP without a local proxy have no connectivity through the tunnel`,
		Suggestion: "point the affected app at the egress bridge (127.0.0.1:18080) or add its host to singbox.admin_bypass_hosts so it leaves the TUN — see USERGUIDE.md#tun-tcp-dead",
	}
	got := runtimeAttentionAlias(alert, "sing-box", false)
	if got != "sing-box: point apps at the egress bridge — TUN TCP plane is dead" {
		t.Fatalf("alias = %q, want the TUN TCP-plane CTA", got)
	}
	if strings.Contains(strings.ToLower(got), "turn off") {
		t.Fatalf("alias = %q, must not advise turning a TUN off", got)
	}
}

// The bridge listener being down is a different incident from the bridge
// refusing requests (fail-closed): there is no listener to refuse anything,
// and the action is freeing the port, not poking sing-box.
func TestRuntimeAttentionAlias_EgressBridgeListenerDown(t *testing.T) {
	alert := events.ConfigFinding{
		Level:      cfgLevelError,
		Field:      "runtime.egress_bridge.listener",
		Message:    "egress bridge 127.0.0.1:18080 is not listening: bind: address already in use — consumers pointed at the bridge have no egress until it rebinds",
		Suggestion: "free port 127.0.0.1:18080 (stop the process holding it) — the supervisor rebinds automatically",
	}
	got := runtimeAttentionAlias(alert, "", false)
	if got != "egress bridge: free its listen port — supervisor is retrying" {
		t.Fatalf("alias = %q, want the listener-down CTA", got)
	}
	if strings.Contains(strings.ToLower(got), "sing-box") {
		t.Fatalf("alias = %q, must not send the user to sing-box for a held port", got)
	}
}
