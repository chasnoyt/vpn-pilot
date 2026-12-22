package orchestrator

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/egressbridge"
	"singbox-watchdog/internal/events"
)

// awaitBridgeAlert drains bus.Events until a RuntimeAlert on the bridge
// listener Field at the wanted severity arrives, or the deadline passes.
func awaitBridgeAlert(t *testing.T, bus *events.Bus, want events.Severity) events.ConfigFinding {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case ev := <-bus.Events:
			if ev.Kind != events.RuntimeAlert || ev.RuntimeAlert.Field != egressBridgeAlertField {
				continue
			}
			if ev.RuntimeAlert.Level == want {
				return ev.RuntimeAlert
			}
		case <-deadline:
			t.Fatalf("no %v alert on %q within deadline", want, egressBridgeAlertField)
		}
	}
}

// A held port must not kill the bridge for the rest of the watchdog session:
// the supervisor raises one SevError alert, keeps retrying, and clears with
// SevInfo as soon as the port frees up (B120.a).
func TestEgressBridge_SupervisorRetriesAndClears(t *testing.T) {
	prevBase, prevCap := egressBridgeRetryBase, egressBridgeRetryCap
	egressBridgeRetryBase, egressBridgeRetryCap = 10*time.Millisecond, 40*time.Millisecond
	t.Cleanup(func() { egressBridgeRetryBase, egressBridgeRetryCap = prevBase, prevCap })

	blocker, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := blocker.Addr().String()

	o := &Orchestrator{bus: events.NewBus(), log: zerolog.Nop()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		o.superviseEgressBridge(ctx, egressbridge.Options{Listen: addr, Upstream: "127.0.0.1:1"})
	}()

	down := awaitBridgeAlert(t, o.bus, events.SevError)
	if down.Suggestion == "" {
		t.Error("down alert has no CTA suggestion")
	}

	_ = blocker.Close()
	awaitBridgeAlert(t, o.bus, events.SevInfo)

	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("supervisor did not exit on ctx cancel")
	}
}
