package orchestrator

import (
	"context"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
)

// tunPlaneHarness builds an orchestrator whose TUN-plane check pops canned
// results in order (each element is one check invocation).
func tunPlaneHarness(t *testing.T, results ...[]events.ConfigFinding) *Orchestrator {
	t.Helper()
	prev := tunPlaneConfirmDelay
	tunPlaneConfirmDelay = time.Millisecond
	t.Cleanup(func() { tunPlaneConfirmDelay = prev })

	queue := results
	o := &Orchestrator{bus: events.NewBus(), log: zerolog.Nop()}
	o.tunPlaneCheck = func() []events.ConfigFinding {
		if len(queue) == 0 {
			return nil
		}
		head := queue[0]
		queue = queue[1:]
		return head
	}
	return o
}

func deadTUNPlaneFinding() []events.ConfigFinding {
	return []events.ConfigFinding{{
		Level:      events.SevWarn,
		Field:      "tun.tcp",
		Message:    "sing-box TUN answers UDP but TCP never connects",
		Suggestion: "point the affected app at the egress bridge",
	}}
}

func nextRuntimeAlert(t *testing.T, o *Orchestrator) (events.ConfigFinding, bool) {
	t.Helper()
	select {
	case ev := <-o.bus.Events:
		if ev.Kind != events.RuntimeAlert {
			t.Fatalf("unexpected event kind %v", ev.Kind)
		}
		return ev.RuntimeAlert, true
	default:
		return events.ConfigFinding{}, false
	}
}

// Two consecutive dead observations raise exactly one alert, re-keyed to the
// runtime Field the UI matches on; a steady-dead plane must not re-raise every
// tick.
func TestTUNPlane_RaisesOnceAfterConfirm(t *testing.T) {
	o := tunPlaneHarness(t, deadTUNPlaneFinding(), deadTUNPlaneFinding(), deadTUNPlaneFinding(), deadTUNPlaneFinding())
	ctx := context.Background()

	raised := o.assertTUNPlane(ctx, false)
	if !raised {
		t.Fatal("confirmed dead plane did not raise")
	}
	alert, ok := nextRuntimeAlert(t, o)
	if !ok {
		t.Fatal("no RuntimeAlert on the bus after a confirmed dead plane")
	}
	if alert.Field != tunPlaneAlertField {
		t.Fatalf("alert Field = %q, want %q", alert.Field, tunPlaneAlertField)
	}
	if alert.Level != events.SevWarn {
		t.Fatalf("alert Level = %v, want SevWarn (alert-only canon)", alert.Level)
	}

	if got := o.assertTUNPlane(ctx, raised); !got {
		t.Fatal("steady-dead plane lost its raised state")
	}
	if _, ok := nextRuntimeAlert(t, o); ok {
		t.Fatal("steady-dead plane re-raised — the attention queue upserts by Field, this is noise")
	}
}

// A single dead observation is not a verdict: when the confirming probe sees a
// healthy plane, nothing raises (host stalls and restart races look exactly
// like this).
func TestTUNPlane_ConfirmGateSuppressesOneOff(t *testing.T) {
	o := tunPlaneHarness(t, deadTUNPlaneFinding(), nil)

	if o.assertTUNPlane(context.Background(), false) {
		t.Fatal("unconfirmed dead observation raised")
	}
	if _, ok := nextRuntimeAlert(t, o); ok {
		t.Fatal("unconfirmed dead observation put an alert on the bus")
	}
}

// Recovery clears immediately with the SevInfo upsert signal on the same Field.
func TestTUNPlane_ClearsOnRecovery(t *testing.T) {
	o := tunPlaneHarness(t, nil)

	if o.assertTUNPlane(context.Background(), true) {
		t.Fatal("healthy plane kept the raised state")
	}
	clear, ok := nextRuntimeAlert(t, o)
	if !ok {
		t.Fatal("no clear alert after recovery")
	}
	if clear.Field != tunPlaneAlertField || clear.Level != events.SevInfo {
		t.Fatalf("clear = {Field:%q Level:%v}, want {%q SevInfo}", clear.Field, clear.Level, tunPlaneAlertField)
	}
}
