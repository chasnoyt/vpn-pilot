package ui

import (
	"strings"
	"testing"
	"time"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

func TestClientInspectorNextActionTogglesWithSpace(t *testing.T) {
	const continuation = "then verify the status panel."
	client := ClientRow{
		Name:  "example",
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Port:  10808,
		Hint:  "Open the native application and enable the proxy listener, " + continuation,
	}
	m := newModelWithClients(10, "example", []ClientRow{client}, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 80, 19
	m.applyEvent(events.Event{Client: client.Name, Kind: events.Exited, At: time.Now()})
	m, _ = m.handleKey(keyMsgFor("down"))
	m, _ = m.handleKey(keyMsgFor("enter"))

	collapsed := m.renderClientInspector(client, m.width)
	if got := ansi.Strip(collapsed); !strings.Contains(got, "[space]") || strings.Contains(got, continuation) {
		t.Fatalf("expected one action line and an expansion hint:\n%s", got)
	}

	m, _ = m.handleKey(keyMsgFor(" "))
	expanded := m.renderClientInspector(client, m.width)
	if !m.clientActionExpanded || lipgloss.Height(expanded) != lipgloss.Height(collapsed)+1 {
		t.Fatalf("Space should add exactly one line to the inspector:\n%s", expanded)
	}
	if got := ansi.Strip(m.renderString()); !strings.Contains(got, continuation) {
		t.Fatalf("the continuation should be visible in the short terminal:\n%s", got)
	}

	m, _ = m.handleKey(keyMsgFor(" "))
	if m.clientActionExpanded {
		t.Fatal("a second Space should collapse the action")
	}
	m, _ = m.handleKey(keyMsgFor(" "))
	m, _ = m.handleKey(keyMsgFor("b"))
	m, _ = m.handleKey(keyMsgFor("enter"))
	if !m.dashboardDetail || m.clientActionExpanded {
		t.Fatal("reopening the inspector should start with the action collapsed")
	}

	m.width = 180
	m, _ = m.handleKey(keyMsgFor(" "))
	if got := ansi.Strip(m.renderClientInspector(client, m.width)); m.clientActionExpanded ||
		strings.Contains(got, "[space]") || !strings.Contains(got, continuation) {
		t.Fatalf("an action that already fits should stay on one line:\n%s", got)
	}
}

func TestClientInspectorNextActionLimitsExpandedHintToTwoLines(t *testing.T) {
	client := ClientRow{Name: "example", Hint: strings.Repeat("例", 90)}
	m := newModelWithClients(10, "example", []ClientRow{client}, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: client.Name, Kind: events.Exited, At: time.Now()})
	m.dashboardDetail = true
	const width = 60

	_, collapsedEnd := m.clientInspectorBody(client, width)
	m.clientActionExpanded = true
	lines, expandedEnd := m.clientInspectorBody(client, width)
	if expandedEnd != collapsedEnd+1 || !strings.HasSuffix(lines[expandedEnd-1], "...") {
		t.Fatalf("expected one continuation line with an overflow marker: %q", lines)
	}
	for _, line := range lines[expandedEnd-2 : expandedEnd] {
		if ansi.StringWidth(line) > width-4 {
			t.Fatalf("action exceeds the inspector's inner width: %q", line)
		}
	}
}
