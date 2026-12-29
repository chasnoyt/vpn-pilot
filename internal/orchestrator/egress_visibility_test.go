package orchestrator

import (
	"testing"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/egress"
	"singbox-watchdog/internal/events"
)

// boardAlertLevel returns the level of the alert on field the TUI would show.
func boardAlertLevel(o *Orchestrator, field string) (events.Severity, bool) {
	for _, e := range o.bus.State.Snapshot() {
		if e.Kind == events.RuntimeAlert && e.RuntimeAlert.Field == field {
			return e.RuntimeAlert.Level, true
		}
	}
	return 0, false
}

func TestIPv6LeakIsJudgedWithoutTheIPv4Lookup(t *testing.T) {
	const field = "egress.ipv6_leak"
	o := New(ownershipMixedKaringConfig(), events.NewBus(), events.NewCommands(), zerolog.Nop())
	state := newEgressVisibilityState()

	o.publishEgressInfo("p", egress.Info{Err: "timeout", IP6: "2001:db8::1"}, true, state)
	if lvl, ok := boardAlertLevel(o, field); !ok || lvl < events.SevWarn {
		t.Fatalf("a working IPv6 path was not reported because the IPv4 lookup failed (level %v, present %v)", lvl, ok)
	}
	o.publishEgressInfo("p", egress.Info{Err: "timeout"}, true, state)
	if lvl, _ := boardAlertLevel(o, field); lvl < events.SevWarn {
		t.Error("two failed lookups are no proof that the leak is gone")
	}
	o.publishEgressInfo("p", egress.Info{IP: "203.0.113.45"}, true, state)
	if lvl, _ := boardAlertLevel(o, field); lvl >= events.SevWarn {
		t.Error("the leak alert stayed after IPv6 stopped answering")
	}
}

// The alert names the profile it was raised for. After a switch nothing would
// withdraw it if the monitor just forgot having raised it.
func TestGeoMismatchIsWithdrawnWithItsProfile(t *testing.T) {
	const field = "egress.geo_mismatch"
	cfg := ownershipMixedKaringConfig()
	cfg.Egress.ExpectByProfile = map[string]config.EgressExpect{"office": {Country: "NL"}}
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	state := newEgressVisibilityState()

	o.publishEgressInfo("office", egress.Info{IP: "203.0.113.45", CountryCode: "DE", IP6: "2001:db8::1"}, true, state)
	if lvl, ok := boardAlertLevel(o, field); !ok || lvl < events.SevWarn {
		t.Fatalf("precondition: geo mismatch not raised (level %v, present %v)", lvl, ok)
	}
	o.forgetProfileEgress(state)
	if lvl, _ := boardAlertLevel(o, field); lvl >= events.SevWarn {
		t.Error("the geo alert of the previous profile stays up after the switch")
	}
	// The leak is about the host; the next probe must still be able to end it.
	o.publishEgressInfo("home", egress.Info{IP: "203.0.113.45", CountryCode: "DE"}, true, state)
	if lvl, _ := boardAlertLevel(o, "egress.ipv6_leak"); lvl >= events.SevWarn {
		t.Error("the leak alert raised before the switch can no longer be withdrawn")
	}
}
