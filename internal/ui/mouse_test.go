package ui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/events"
)

func rightClickMsg() tea.MouseMsg {
	return tea.MouseClickMsg{Button: tea.MouseRight}
}

func leftClickMsg() tea.MouseMsg {
	return tea.MouseClickMsg{Button: tea.MouseLeft}
}

func TestView_DisablesMouseReportingForNativeSelection(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))

	if got := m.View().MouseMode; got != tea.MouseModeNone {
		t.Fatalf("MouseMode = %v, want MouseModeNone", got)
	}
}

func TestMouse_RightClickIsNoOp(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.appendLog(events.LogEntry{
		At:    time.Date(2026, 4, 22, 15, 4, 10, 0, time.UTC),
		Level: events.LvlInfo, Source: events.SrcSingBox,
		Msg: "tunnel started",
	})
	m.appendLog(events.LogEntry{
		At:    time.Date(2026, 4, 22, 15, 4, 11, 0, time.UTC),
		Level: events.LvlWarn, Source: events.SrcActivator,
		Client: "ov-home", Msg: "adapter flap",
	})

	nm, _ := m.Update(rightClickMsg())
	m = nm.(model)

	if len(m.logs) != 2 {
		t.Fatalf("right-click should not append feedback logs; got %+v", m.logs)
	}
	for _, l := range m.logs {
		if strings.Contains(l.Msg, "copied") && strings.Contains(l.Msg, "clipboard") {
			t.Fatalf("right-click must not copy logs anymore; got %+v", m.logs)
		}
	}
}

func TestMouse_LeftClickIsNoOp(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.appendLog(events.LogEntry{At: time.Now(), Msg: "hello"})

	_, _ = m.Update(leftClickMsg())

	if len(m.logs) != 1 {
		t.Errorf("left-click should not mutate logs; got %+v", m.logs)
	}
}

func TestMouse_IgnoredWhileWizardActive(t *testing.T) {
	m := modelWithWizardDeps(t, make(chan events.Command, 4))
	m.appendLog(events.LogEntry{At: time.Now(), Msg: "pre-wizard"})
	m = sendKey(m, keyMsgFor("w"))
	if m.wizard == nil {
		t.Fatal("precondition: wizard must be open")
	}

	_, _ = m.Update(rightClickMsg())

	if len(m.logs) != 1 {
		t.Errorf("mouse events must be ignored while wizard is on screen; got %+v", m.logs)
	}
}
