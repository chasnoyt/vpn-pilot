package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

// B177: a hold of the failure policy (the client tool rejected the login)
// shows its own action on the client's row — not the generic "frozen; check
// logs" alias — once, and goes away when the client runs again.
func TestAttention_NeedsUserHoldReplacesFrozenAlias(t *testing.T) {
	rows := []ClientRow{{Name: "corp-vpn", RunBy: "cli", Type: "tunnel", Adapter: "TAP"}}
	m := newModelWithClients(10, "p", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "corp-vpn", Kind: events.Frozen, At: time.Now()})
	m.applyEvent(events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: events.ConfigFinding{
		Level:      events.SevError,
		Field:      "runtime.client.corp-vpn.needs_user",
		Client:     "corp-vpn",
		Message:    "corp-vpn: the client tool reports the login was rejected (exit 77) — automatic attempts stopped",
		Suggestion: "check the saved password/TOTP, then restart it [n]",
	}})

	var hits []attentionItem
	for _, item := range m.attentionQueue() {
		if item.target == "corp-vpn" {
			hits = append(hits, item)
		}
	}
	if len(hits) != 1 {
		t.Fatalf("attention items for the held client = %d, want 1: %+v", len(hits), hits)
	}
	if want := "corp-vpn: check the saved password/TOTP, then restart it [n]"; hits[0].alias != want {
		t.Errorf("alias = %q, want %q", hits[0].alias, want)
	}
	if !strings.Contains(hits[0].text, "login was rejected") {
		t.Errorf("pane text = %q, want the tool's fact", hits[0].text)
	}

	m.applyEvent(events.Event{Client: "corp-vpn", Kind: events.Running, At: time.Now()})
	if _, ok := m.clientNeedsUserAlert("corp-vpn"); ok {
		t.Error("needs-user alert survived the client running again")
	}
}
