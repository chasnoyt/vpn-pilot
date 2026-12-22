package ui

import (
	"testing"

	"singbox-watchdog/internal/events"
)

func TestLogShownOnScreen_HidesInfoUI(t *testing.T) {
	cases := []struct {
		name string
		e    events.LogEntry
		show bool
	}{
		{"info+ui hidden", events.LogEntry{Level: events.LvlInfo, Source: events.SrcUI}, false},
		{"warn+ui shown", events.LogEntry{Level: events.LvlWarn, Source: events.SrcUI}, true},
		{"error+ui shown", events.LogEntry{Level: events.LvlError, Source: events.SrcUI}, true},
		{"info+supervisor hidden", events.LogEntry{Level: events.LvlInfo, Source: events.SrcSupervisor}, false},
		{"warn+supervisor shown", events.LogEntry{Level: events.LvlWarn, Source: events.SrcSupervisor}, true},
		{"info+singbox shown", events.LogEntry{Level: events.LvlInfo, Source: events.SrcSingBox}, true},
	}
	for _, tc := range cases {
		if got := logShownOnScreen(tc.e); got != tc.show {
			t.Errorf("%s: logShownOnScreen=%v, want %v", tc.name, got, tc.show)
		}
	}
}
