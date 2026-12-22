package ui

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

// findAttentionByTarget returns the first actionable item whose target matches,
// or false. Used by nav tests that assert per-item destinations regardless of
// queue ordering.
func findAttentionByTarget(items []attentionItem, target string) (attentionItem, bool) {
	for _, it := range items {
		if it.target == target {
			return it, true
		}
	}
	return attentionItem{}, false
}

func TestAttentionNav_ClientDownPointsAtDashboardCard(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "ac-corp", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Exited, At: time.Now()})

	item, ok := findAttentionByTarget(m.actionableAttentionItems(), "v2rayn")
	if !ok {
		t.Fatalf("expected actionable item for down client v2rayn")
	}
	if item.navTab != tabDashboard {
		t.Errorf("client-down nav should stay on Dashboard, got tab %d", item.navTab)
	}
	if item.navClient != "v2rayn" {
		t.Errorf("client-down nav should preselect the client, got navClient %q", item.navClient)
	}
}

func TestAttentionNav_RouteOwnershipPointsAtControl(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "routes.default",
			Client:     "karing",
			Message:    `default route is currently owned by "Karing TUN Network Adapter", not the configured sing-box TUN`,
			Suggestion: "Turn off Karing TUN mode. Keep Karing system proxy ON.",
		},
	})

	item, ok := m.primaryAttention()
	if !ok {
		t.Fatalf("expected a primary attention item")
	}
	if item.navTab != tabControl {
		t.Errorf("route/DNS ownership conflict should drill into Control, got tab %d", item.navTab)
	}
}

func TestAttentionNav_AccessGroupsPointsAtEditRoutes(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:   cfgLevelWarn,
			Field:   "access_groups",
			Message: "access_groups routing policy proposal ready",
		},
	})

	item, ok := findAttentionByTarget(m.actionableAttentionItems(), "sing-box")
	if !ok {
		t.Fatalf("expected an actionable access_groups item")
	}
	if item.navTab != tabConflicts {
		t.Errorf("access_groups proposal should drill into Edit routes, got tab %d", item.navTab)
	}
}

func TestAttentionFocus_EnterNavigatesToDestinationTab(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:   cfgLevelWarn,
			Field:   "routes.default",
			Client:  "karing",
			Message: `default route owner is not sing-box`,
		},
	})
	if m.activeTab != tabDashboard {
		t.Fatalf("precondition: expected to start on Dashboard")
	}

	m.toggleAttentionFocus()
	if !m.attentionActive {
		t.Fatalf("[a] should activate Actions-needed focus when items exist")
	}
	m.enterFlow()

	if m.activeTab != tabControl {
		t.Errorf("Enter on a route-ownership item should jump to Control, got tab %d", m.activeTab)
	}
	if m.attentionActive {
		t.Errorf("navigation should clear Actions-needed focus")
	}
}

func TestAttentionFocus_EnterPreselectsClientCard(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "ac-corp", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "ov-home", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Exited, At: time.Now()})

	m.toggleAttentionFocus()
	m.enterFlow()

	// v2rayn is rows index 2; card 0 is sing-box, so focusIdx should be 3.
	wantIdx, ok := m.clientCardIndex("v2rayn")
	if !ok {
		t.Fatalf("clientCardIndex missing v2rayn")
	}
	if m.activeTab != tabDashboard {
		t.Errorf("client-down item should keep Dashboard, got tab %d", m.activeTab)
	}
	if m.focusIdx != wantIdx {
		t.Errorf("Enter should preselect the client card (focusIdx=%d), got %d", wantIdx, m.focusIdx)
	}
}

func TestAttentionFocus_ToggleNoOpWhenNothingActionable(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "ac-corp", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "ov-home", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Running, At: time.Now()})

	m.toggleAttentionFocus()
	if m.attentionActive {
		t.Errorf("[a] must not trap focus when there is nothing actionable")
	}
}

func TestRenderActionsNeededNav_ShowsListAndFocusedCTA(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "ac-corp", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Exited, At: time.Now()})

	out := m.renderActionsNeededNav(120)
	if !strings.Contains(out, "Actions needed") {
		t.Fatalf("expected an Actions needed panel, got:\n%s", out)
	}
	if !strings.Contains(out, "v2rayn") {
		t.Errorf("panel should list the down client, got:\n%s", out)
	}

	m.toggleAttentionFocus()
	focused := m.renderActionsNeededNav(120)
	if !strings.Contains(focused, "go:") {
		t.Errorf("focused row should show its Enter destination, got:\n%s", focused)
	}
}

func TestRenderActionsNeededNav_EmptyWhenHealthy(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "ac-corp", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "ov-home", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Running, At: time.Now()})

	if out := m.renderActionsNeededNav(120); out != "" {
		t.Errorf("no actionable items should render no panel, got:\n%s", out)
	}
}

func TestAttentionFocus_BeyondFirstSixRemainsVisible(t *testing.T) {
	m := newModelWithClients(10, "p", nil, make(chan events.Command, 4))
	for i := 0; i < 8; i++ {
		m.addRuntimeAlert(events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      fmt.Sprintf("audit.%d", i),
			Message:    fmt.Sprintf("Incident %d", i),
			Suggestion: "Inspect details",
		})
	}
	m.attentionActive = true
	m.attentionIdx = 6
	got := m.renderActionsNeededNav(100)
	if !strings.Contains(got, "Incident 6") || !strings.Contains(got, "7/8") {
		t.Fatalf("selected seventh alert is hidden:\n%s", got)
	}
}
