package events

import (
	"fmt"
	"testing"
	"time"
)

func alertEvent(field, client string, level Severity) Event {
	return Event{Kind: RuntimeAlert, RuntimeAlert: ConfigFinding{Level: level, Field: field, Client: client}}
}

// An alert is raised once and withdrawn once. Losing either send to a full
// Events queue would hide a fault or leave its chip up for good, so both are
// board state — and so are the one-shot answers the TUI waits for.
func TestPublishKeepsOneShotEventsWhenEventsIsFull(t *testing.T) {
	bus := NewBus()
	for len(bus.Events) < cap(bus.Events) {
		bus.Events <- Event{Kind: ProbeChecked}
	}
	bus.Publish(alertEvent("runtime.uplink", "", SevWarn))
	bus.Publish(alertEvent("tunnel-health:vpn", "vpn", SevWarn))
	bus.Publish(alertEvent("Tunnel-Health:VPN", "VPN", SevInfo)) // the TUI ignores case too
	bus.Publish(Event{Kind: ConfigChecked, Findings: []ConfigFinding{{Field: "a"}}})
	bus.Publish(Event{Kind: TraceURLChecked, TraceURL: TraceURLResult{URL: "https://example.com"}})

	got := map[string]Event{}
	for _, e := range bus.State.Snapshot() {
		key, _ := StateKey(e)
		got[key] = e
	}
	if len(got) != 4 {
		t.Fatalf("board holds %d entries, want 4 (two alerts, findings, trace): %v", len(got), got)
	}
	if e, ok := got["alert:tunnel-health:vpn\x00vpn"]; !ok || e.RuntimeAlert.Level != SevInfo {
		t.Errorf("tunnel alert on the board = %+v (present=%v), want its withdrawal", e.RuntimeAlert, ok)
	}
	if e := got["alert:runtime.uplink\x00"]; e.RuntimeAlert.Level != SevWarn {
		t.Errorf("uplink alert on the board = %+v, want it raised", e.RuntimeAlert)
	}
}

// Some alert fields carry a PID, so the board must not remember every withdrawn
// alert of a months-long run; an active one is never forgotten.
func TestStateBoardForgetsOldWithdrawnAlertsOnly(t *testing.T) {
	b := NewStateBoard()
	b.Record(alertEvent("active", "", SevError))
	const n = 10 * maxClearedAlerts
	for i := 0; i < n; i++ {
		field := fmt.Sprintf("leak.%d", i)
		b.Record(alertEvent(field, "karing", SevWarn))
		b.Record(alertEvent(field, "", SevInfo)) // no client named: covers every client
	}
	snap := b.Snapshot()
	if len(snap) != maxClearedAlerts+1 {
		t.Fatalf("board holds %d entries, want the active alert and %d withdrawals", len(snap), maxClearedAlerts)
	}
	if snap[0].RuntimeAlert.Field != "active" {
		t.Errorf("oldest entry = %+v, want the still active alert", snap[0].RuntimeAlert)
	}
	if last, want := snap[len(snap)-1].RuntimeAlert.Field, fmt.Sprintf("leak.%d", n-1); last != want {
		t.Errorf("newest entry = %q, want %q", last, want)
	}
}

// The B124 contract: a state event published while bus.Events is full is not
// lost — it is on the board, stamped, and the board signals a change — and
// the producer did not block.
func TestPublishRecordsStateEvenWhenEventsIsFull(t *testing.T) {
	bus := NewBus()
	for len(bus.Events) < cap(bus.Events) {
		bus.Events <- Event{Kind: ProbeChecked}
	}

	done := make(chan struct{})
	go func() {
		bus.Publish(Event{Kind: ProfileSwitched, Profile: "p2", At: time.Now()})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Publish blocked on a full Events queue; producers must never block")
	}

	select {
	case <-bus.State.Changed():
	default:
		t.Fatal("board did not signal the change")
	}
	snap := bus.State.Snapshot()
	if len(snap) != 1 || snap[0].Kind != ProfileSwitched || snap[0].Profile != "p2" || snap[0].Seq == 0 {
		t.Fatalf("board = %+v, want the dropped ProfileSwitched(p2) with a Seq", snap)
	}
}

func TestStateBoardKeepsLatestPerKeyInBoardOrder(t *testing.T) {
	bus := NewBus()
	go func() {
		for range bus.Events { // keep Events flowing; the board is under test
		}
	}()
	bus.Publish(Event{Kind: Running, Client: "karing"})
	bus.Publish(Event{Kind: ProfileSwitched, Profile: "p1"})
	bus.Publish(Event{Kind: Exited, Client: "karing"})
	bus.Publish(Event{Kind: Running}) // sing-box
	bus.Publish(Event{Kind: ProfileSwitched, Profile: "p2"})
	bus.Publish(Event{Kind: ProbeChecked})                   // telemetry: not state
	bus.Publish(Event{Kind: ConfigApplied})                  // rollback snapshot
	bus.Publish(Event{Kind: ConfigApplied, ConfigPath: "x"}) // file move keeps its own slot

	snap := bus.State.Snapshot()
	var got []string
	for i, e := range snap {
		if i > 0 && e.Seq <= snap[i-1].Seq {
			t.Fatalf("snapshot not in board order: %+v", snap)
		}
		key, _ := StateKey(e)
		got = append(got, key+"="+e.Kind.String()+e.Profile)
	}
	want := []string{
		"state:karing=exited",
		"state:=running",
		"profile=profile-switchedp2",
		"config=config-applied",
		"config-file=config-applied",
	}
	if len(got) != len(want) {
		t.Fatalf("board = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("board = %v, want %v", got, want)
		}
	}
}

func TestPublishWithoutBoardStillSends(t *testing.T) {
	bus := &Bus{Events: make(chan Event, 1)}
	bus.Publish(Event{Kind: Running})
	if e := <-bus.Events; e.Kind != Running || e.Seq != 0 {
		t.Fatalf("got %+v, want an unstamped Running", e)
	}
	if bus.State.Changed() != nil {
		t.Fatal("a nil board must expose a nil (never-ready) channel")
	}
}
