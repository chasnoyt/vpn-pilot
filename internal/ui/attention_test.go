package ui

import (
	"testing"

	"singbox-watchdog/internal/events"
)

// TestConfigErrorAttentionText pins down the **info** contract for B62
// fast-fail categories. The text appears in the Dashboard "Actions needed"
// list (item.text) and must describe what happened with the structured facts
// the classifier + portconflict.Lookup extracted — no action verbs. The
// call-to-action half lives on the header alias.
//
// See .claude/rules/ui-attention.md for the slot convention.
func TestConfigErrorAttentionText(t *testing.T) {
	tests := []struct {
		name     string
		msg      string
		category string
		detail   map[string]string
		want     string
	}{
		// ---- B62 BindConflict info — live regression from 2026-06-06 debug
		{
			name:     "live regression: pane shows port + process + PID from B62 live debug",
			category: "bind-conflict",
			detail:   map[string]string{"host": "127.0.0.1", "port": "18080", "pid": "71384", "process": "node"},
			want:     "port 18080 held by node (PID 71384)",
		},
		{
			name:     "bind-conflict info: port + process without PID (rare race)",
			category: "bind-conflict",
			detail:   map[string]string{"port": "18080", "process": "node"},
			want:     "port 18080 held by node",
		},
		{
			name:     "bind-conflict info: port only (lookup failed)",
			category: "bind-conflict",
			detail:   map[string]string{"port": "18080"},
			want:     "port 18080 already in use",
		},
		{
			name:     "bind-conflict info: no detail at all (classifier could not parse port)",
			category: "bind-conflict",
			detail:   nil,
			want:     "a sing-box port is already in use",
		},

		// ---- B62 Permission
		{
			name:     "permission-denied describes the startup-phase failure",
			category: "permission-denied",
			detail:   nil,
			want:     "permission denied at startup",
		},

		// ---- B62 MissingDep
		{
			name:     "missing-dep with resource interpolates the resource name",
			category: "missing-dep",
			detail:   map[string]string{"resource": "./bin/sing-box.json"},
			want:     "missing: ./bin/sing-box.json",
		},
		{
			name:     "missing-dep with resource interpolates the adapter name",
			category: "missing-dep",
			detail:   map[string]string{"resource": "singbox-master-tun"},
			want:     "missing: singbox-master-tun",
		},
		{
			name:     "missing-dep without resource — generic fallback",
			category: "missing-dep",
			detail:   nil,
			want:     "a referenced file or adapter is missing",
		},

		// ---- B62 ConfigParse
		{
			name:     "config-parse points at schema validation",
			category: "config-parse",
			detail:   nil,
			want:     "config.yaml failed schema validation",
		},

		// ---- Legacy / fallback paths surface the FATAL tail as context
		{
			name:     "no category falls back to raw FATAL tail (trimmed)",
			msg:      `  some opaque FATAL the classifier did not recognize  `,
			category: "",
			want:     "some opaque FATAL the classifier did not recognize",
		},
		{
			name:     "no category + empty msg → generic fallback",
			msg:      "",
			category: "",
			want:     "sing-box reported a config error (no detail)",
		},
		{
			name:     "unknown category falls through to legacy (raw msg)",
			msg:      "something happened",
			category: "future-uncategorized-category",
			want:     "something happened",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := configErrorAttentionText(tt.msg, tt.category, tt.detail)
			if got != tt.want {
				t.Errorf("\n got: %q\nwant: %q", got, tt.want)
			}
		})
	}
}

// TestConfigErrorAttentionAlias pins down the **call-to-action** contract
// for B62 fast-fail categories. The alias appears in the header chip and
// must be verb-led with the [hotkey] — the user glances here to know what
// to do next. The descriptive info lives on the attention pane text.
//
// See .claude/rules/ui-attention.md for the slot convention.
func TestConfigErrorAttentionAlias(t *testing.T) {
	tests := []struct {
		name     string
		msg      string
		category string
		detail   map[string]string
		want     string
	}{
		{
			name:     "live regression: bind-conflict CTA names the specific process (B62 live debug)",
			category: "bind-conflict",
			detail:   map[string]string{"port": "18080", "pid": "71384", "process": "node"},
			want:     "sing-box: kill node.exe (PID 71384) and restart [o]",
		},
		{
			name:     "bind-conflict CTA: process without PID (rare race after lookup)",
			category: "bind-conflict",
			detail:   map[string]string{"port": "18080", "process": "node"},
			want:     "sing-box: kill node.exe and restart [o]",
		},
		{
			name:     "bind-conflict CTA: process name already has .exe — not doubled",
			category: "bind-conflict",
			detail:   map[string]string{"port": "18080", "pid": "71384", "process": "Some.EXE"},
			want:     "sing-box: kill Some.EXE (PID 71384) and restart [o]",
		},
		{
			name:     "bind-conflict CTA: port only (lookup failed) — generic free-port wording",
			category: "bind-conflict",
			detail:   map[string]string{"port": "18080"},
			want:     "sing-box: free port 18080 and restart [o]",
		},
		{
			name:     "bind-conflict CTA: no detail at all — static alias fallback",
			category: "bind-conflict",
			detail:   nil,
			want:     "sing-box: stop the holder process and restart [o]",
		},
		{
			name:     "permission-denied alias asks for UAC re-launch",
			category: "permission-denied",
			want:     "sing-box: restart watchdog as Administrator (UAC)",
		},
		{
			name:     "missing-dep alias names the missing resource and asks for restart",
			category: "missing-dep",
			detail:   map[string]string{"resource": "./bin/sing-box.json"},
			want:     "sing-box: provide ./bin/sing-box.json and restart [o]",
		},
		{
			name:     "missing-dep alias without resource — static fallback",
			category: "missing-dep",
			detail:   nil,
			want:     "sing-box: fix the missing dependency and restart [o]",
		},
		{
			name:     "config-parse routes to the legacy YAML alias (wizard CTA)",
			category: "config-parse",
			want:     "sing-box: fix config.yaml in Advanced Wizard [w]",
		},

		// ---- Legacy / fallback paths
		{
			name: "legacy: no category + binary msg → binary alias",
			msg:  "sing-box.exe not found",
			want: "sing-box: install sing-box.exe or fix singbox.path",
		},
		{
			name: "legacy: no category + generic msg → yaml wizard alias",
			msg:  "some other failure",
			want: "sing-box: fix config.yaml in Advanced Wizard [w]",
		},
		{
			name:     "unknown category falls through to legacy yaml alias",
			category: "future-thing",
			msg:      "x",
			want:     "sing-box: fix config.yaml in Advanced Wizard [w]",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := configErrorAttentionAlias(tt.msg, tt.category, tt.detail)
			if got != tt.want {
				t.Errorf("\n got: %q\nwant: %q", got, tt.want)
			}
		})
	}
}

// Leak findings must rank with "the egress policy is not in force" rather than
// with generic runtime notes, and must navigate where the fix lives. The
// user's own report of the 2026-09-16 incident was "I only found out from a
// website" -- the finding was there, it just did not stand out.
func TestAttention_LoopbackLeakRanksAndNavigates(t *testing.T) {
	leak := events.ConfigFinding{
		Level:      cfgLevelError,
		Field:      "runtime.leak.door.3167.chrome.21684",
		Client:     "karing",
		Message:    "chrome (pid 21684) holds 10 connections to 127.0.0.1:3167 (karing)",
		Suggestion: "restart chrome so it re-reads its proxy settings",
	}
	sysproxy := events.ConfigFinding{
		Level:      cfgLevelWarn,
		Field:      "runtime.leak.sysproxy",
		Message:    "system proxy is on and points at 127.0.0.1:3167",
		Suggestion: "turn the system proxy off",
	}
	generic := events.ConfigFinding{
		Level:   cfgLevelError,
		Field:   "runtime.something.else",
		Message: "an unrelated runtime note",
	}

	if !runtimeAlertIsLoopbackLeak(leak) || !runtimeAlertIsLoopbackLeak(sysproxy) {
		t.Fatal("leak predicate must match both the per-process and system-proxy fields")
	}
	if runtimeAlertIsLoopbackLeak(generic) {
		t.Fatal("leak predicate must not match unrelated runtime fields")
	}
	if !runtimeAlertIsSystemProxyLeak(sysproxy) || runtimeAlertIsSystemProxyLeak(leak) {
		t.Fatal("system-proxy predicate must match only the sysproxy field")
	}

	if tab, client := runtimeAttentionNav(leak, "karing"); tab != tabDashboard || client != "karing" {
		t.Errorf("leak nav = (%v, %q), want the client card on the dashboard", tab, client)
	}
	if tab, _ := runtimeAttentionNav(sysproxy, "sing-box"); tab != tabSysProxy {
		t.Errorf("system-proxy nav = %v, want the System proxy tab where that layer is managed", tab)
	}
}
