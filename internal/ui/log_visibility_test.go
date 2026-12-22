package ui

import (
	"testing"

	"singbox-watchdog/internal/events"
)

// TestLogVisibleOnTab_DashboardHidesUIInfo pins the rule that the Dashboard
// Operations log strips out INFO entries emitted by the UI itself (tab
// switches, focus changes, etc.) and all supervisor INFO (guard heartbeats +
// lifecycle noise, hidden 2026-06-20) while still surfacing real-world
// activity: WARN/ERROR from any source, plus client-tagged INFO lines.
func TestLogVisibleOnTab_DashboardHidesUIInfo(t *testing.T) {
	cases := []struct {
		name string
		e    events.LogEntry
		want bool
	}{
		{
			name: "UI INFO hidden on Dashboard (transient self-narration)",
			e:    events.LogEntry{Level: events.LvlInfo, Source: events.SrcUI, Msg: "tab focus changed"},
			want: false,
		},
		{
			name: "UI WARN still visible (real-world action)",
			e:    events.LogEntry{Level: events.LvlWarn, Source: events.SrcUI, Msg: "selection out of range"},
			want: true,
		},
		{
			name: "UI ERROR still visible",
			e:    events.LogEntry{Level: events.LvlError, Source: events.SrcUI, Msg: "render failure"},
			want: true,
		},
		{
			name: "Supervisor INFO now hidden (guard heartbeats + lifecycle noise)",
			e:    events.LogEntry{Level: events.LvlInfo, Source: events.SrcSupervisor, Msg: "starting sing-box"},
			want: false,
		},
		{
			name: "Supervisor WARN still visible (level short-circuit)",
			e:    events.LogEntry{Level: events.LvlWarn, Source: events.SrcSupervisor, Msg: "probe failed"},
			want: true,
		},
		{
			name: "Client-tagged INFO still visible",
			e:    events.LogEntry{Level: events.LvlInfo, Source: events.SrcActivator, Client: "karing", Msg: "karing is up"},
			want: true,
		},
		{
			name: "sing-box INFO still hidden (pre-existing rule)",
			e:    events.LogEntry{Level: events.LvlInfo, Source: events.SrcSingBox, Msg: "DNS storm guard active"},
			want: false,
		},
		{
			name: "sing-box WARN still passes via the level short-circuit at top",
			e:    events.LogEntry{Level: events.LvlWarn, Source: events.SrcSingBox, Msg: "legacy outbounds deprecated"},
			want: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := logVisibleOnTab(tabDashboard, tc.e); got != tc.want {
				t.Errorf("logVisibleOnTab(Dashboard) = %v, want %v\n  entry=%+v", got, tc.want, tc.e)
			}
		})
	}
}

// TestLogVisibleOnTab_OtherTabsStillSurfaceUIInfo confirms the Dashboard gate
// is scoped to that tab — Diagnose / Connections / Control still let UI INFO
// through (their pre-existing rules explicitly include events.SrcUI).
func TestLogVisibleOnTab_OtherTabsStillSurfaceUIInfo(t *testing.T) {
	uiInfo := events.LogEntry{Level: events.LvlInfo, Source: events.SrcUI, Msg: "selection moved"}
	for _, tab := range []dashboardTab{tabRouting, tabConflicts, tabControl, tabConnections} {
		if !logVisibleOnTab(tab, uiInfo) {
			t.Errorf("tab=%v dropped UI INFO; the Dashboard gate must not leak into other tabs", tab)
		}
	}
}
