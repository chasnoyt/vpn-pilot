package orchestrator

import (
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
)

func TestEmitEgressAuditFindingsCreatesAlertAndClear(t *testing.T) {
	bus := events.NewBus()
	o := New(ownershipKaringConfig(), bus, events.NewCommands(), zerolog.Nop())
	state := newEgressAuditState()
	finding := events.ConfigFinding{
		Level:      1,
		Field:      "security.egress_audit.clients.karing",
		Client:     "karing",
		Message:    "karing opened outbound endpoint(s) outside the egress audit allowlist: 203.0.113.20:443",
		Suggestion: "review learned endpoint",
	}

	o.emitEgressAuditFindings([]events.ConfigFinding{finding}, state)
	ev := <-bus.Events
	if ev.Kind != events.RuntimeAlert {
		t.Fatalf("event kind = %s, want runtime alert", ev.Kind)
	}
	if ev.RuntimeAlert.Client != "karing" || !strings.Contains(ev.RuntimeAlert.Message, "203.0.113.20:443") {
		t.Fatalf("unexpected runtime alert: %#v", ev.RuntimeAlert)
	}

	o.emitEgressAuditFindings([]events.ConfigFinding{finding}, state)
	select {
	case ev := <-bus.Events:
		t.Fatalf("duplicate egress audit alert should be suppressed, got %#v", ev)
	default:
	}

	o.emitEgressAuditFindings(nil, state)
	ev = <-bus.Events
	if ev.Kind != events.RuntimeAlert || ev.RuntimeAlert.Level != 0 || ev.RuntimeAlert.Client != "karing" {
		t.Fatalf("expected info clear alert for karing, got %#v", ev)
	}
}
