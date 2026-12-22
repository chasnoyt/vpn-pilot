package ui

import (
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// boardOf publishes evs on a fresh bus whose Events queue is already full, so
// every one of them is "dropped" exactly as in the B124 failure, and returns
// what the UI pump would send: the board snapshot.
func boardOf(t *testing.T, evs ...events.Event) (stateBoardMsg, []events.Event) {
	t.Helper()
	bus := events.NewBus()
	for len(bus.Events) < cap(bus.Events) {
		bus.Events <- events.Event{Kind: events.ProbeChecked}
	}
	var stamped []events.Event
	for _, e := range evs {
		bus.Publish(e)
		// Publish stamps a copy; recover the Seq from the board.
		snap := bus.State.Snapshot()
		stamped = append(stamped, snap[len(snap)-1])
	}
	return stateBoardMsg(bus.State.Snapshot()), stamped
}

// The TUI converges on the supervisor's profile even though ProfileSwitched
// never reached it through bus.Events.
func TestStateBoard_DroppedProfileSwitchStillConverges(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	board, _ := boardOf(t, events.Event{Kind: events.ProfileSwitched, Profile: "corp-full", At: time.Now()})

	nm, _, handled := m.applyBackgroundMsg(board)
	if !handled {
		t.Fatal("stateBoardMsg must be handled on every screen")
	}
	if nm.activeProfile != "corp-full" || len(nm.clients) != 3 {
		t.Fatalf("after the board: profile=%q clients=%d, want corp-full / 3", nm.activeProfile, len(nm.clients))
	}
}

// A copy of an older transition arriving after a newer one (Events and the
// board race in the pump) must not roll the key back, and the second copy of
// the same transition must be a no-op.
func TestStateBoard_StaleAndDuplicateCopiesAreIgnored(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	board, stamped := boardOf(t,
		events.Event{Kind: events.Running, Client: "ac-corp", At: time.Now()},
		events.Event{Kind: events.Exited, Client: "ac-corp", At: time.Now()},
	)
	running, exited := stamped[0], stamped[1]

	m, _ = m.applyStateBoard(board) // carries only the latest: Exited
	if got := m.clientState["ac-corp"].kind; got != events.Exited {
		t.Fatalf("after the board ac-corp = %v, want exited", got)
	}
	m, _ = m.applyEventMsg(running) // the older copy, late from Events
	if got := m.clientState["ac-corp"].kind; got != events.Exited {
		t.Fatalf("a stale Running rolled ac-corp back to %v", got)
	}
	m.clientState["ac-corp"] = clientState{kind: events.Frozen} // mark: a re-apply would overwrite
	m, _ = m.applyEventMsg(exited)                              // duplicate of what the board applied
	if got := m.clientState["ac-corp"].kind; got != events.Frozen {
		t.Fatal("the duplicate Exited was applied a second time")
	}
}

// Events that never went through the board (Seq 0) keep today's behaviour.
func TestStateBoard_UnstampedEventsAlwaysApply(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m, _ = m.applyEventMsg(events.Event{Kind: events.Running, Client: "ac-corp"})
	m, _ = m.applyEventMsg(events.Event{Kind: events.Exited, Client: "ac-corp"})
	if got := m.clientState["ac-corp"].kind; got != events.Exited {
		t.Fatalf("ac-corp = %v, want exited", got)
	}
}

// A failed CmdReloadProfile hands the running snapshot back through the
// board; the TUI adopts it as its working copy.
func TestStateBoard_RollbackConfigIsAdopted(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.cfg = &config.Config{DefaultProfile: "edited"}
	running := &config.Config{DefaultProfile: "corp"}
	board, _ := boardOf(t, events.Event{Kind: events.ConfigApplied, Config: running, At: time.Now()})

	m, _ = m.applyStateBoard(board)
	if m.cfg != running {
		t.Fatal("the rolled-back snapshot must replace the TUI's working copy")
	}
}

// Shutdown delivered only through the board still quits the program.
func TestStateBoard_ShutdownQuits(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	board, _ := boardOf(t, events.Event{Kind: events.Shutdown, At: time.Now()})
	_, cmd := m.applyStateBoard(board)
	if cmd == nil {
		t.Fatal("want a quit command from a board-only Shutdown")
	}
}
