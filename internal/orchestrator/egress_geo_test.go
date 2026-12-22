package orchestrator

import (
	"testing"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/egress"
	"singbox-watchdog/internal/events"
)

func TestEgressGeoExpectation_UpsertThenClear(t *testing.T) {
	cfg := ownershipMixedKaringConfig()
	cfg.Egress.ExpectByProfile = map[string]config.EgressExpect{"travel": {Country: "RU"}}
	bus := events.NewBus()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())
	state := newEgressVisibilityState()

	// Observed DE != expected RU → one warn alert.
	o.checkEgressGeoExpectation("travel", egress.Info{CountryCode: "DE"}, state)
	ev := <-bus.Events
	if ev.Kind != events.RuntimeAlert || ev.RuntimeAlert.Field != "egress.geo_mismatch" || ev.RuntimeAlert.Level != 1 {
		t.Fatalf("expected geo_mismatch warn, got %#v", ev)
	}

	// Still mismatching → debounced, no duplicate alert.
	o.checkEgressGeoExpectation("travel", egress.Info{CountryCode: "DE"}, state)
	select {
	case ev := <-bus.Events:
		t.Fatalf("duplicate mismatch must be suppressed, got %#v", ev)
	default:
	}

	// Now exits via RU → clear (Level 0).
	o.checkEgressGeoExpectation("travel", egress.Info{CountryCode: "RU"}, state)
	ev = <-bus.Events
	if ev.RuntimeAlert.Field != "egress.geo_mismatch" || ev.RuntimeAlert.Level != 0 {
		t.Fatalf("expected geo_mismatch clear, got %#v", ev)
	}
}

func TestEgressGeoExpectation_NoExpectationNoAlert(t *testing.T) {
	cfg := ownershipMixedKaringConfig() // no ExpectByProfile
	bus := events.NewBus()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())
	state := newEgressVisibilityState()
	o.checkEgressGeoExpectation("travel", egress.Info{CountryCode: "DE"}, state)
	select {
	case ev := <-bus.Events:
		t.Fatalf("no expectation for profile → no alert, got %#v", ev)
	default:
	}
}

func TestEgressGeoExpectation_LookupErrorIsNoop(t *testing.T) {
	cfg := ownershipMixedKaringConfig()
	cfg.Egress.ExpectByProfile = map[string]config.EgressExpect{"travel": {Country: "RU"}}
	bus := events.NewBus()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())
	state := newEgressVisibilityState()
	o.checkEgressGeoExpectation("travel", egress.Info{Err: "lookup failed"}, state)
	select {
	case ev := <-bus.Events:
		t.Fatalf("lookup error must not raise/clear geo alert, got %#v", ev)
	default:
	}
}
