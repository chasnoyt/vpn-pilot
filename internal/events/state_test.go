package events

import (
	"testing"
	"time"
)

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
