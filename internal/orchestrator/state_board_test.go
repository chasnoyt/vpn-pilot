package orchestrator

import (
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// boardEntry waits until the orchestrator's state board holds an event that
// satisfies match and returns it.
func boardEntry(t *testing.T, o *Orchestrator, what string, match func(events.Event) bool) events.Event {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range o.bus.State.Snapshot() {
			if match(e) {
				return e
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("%s not on the state board within timeout; board = %+v", what, o.bus.State.Snapshot())
	return events.Event{}
}

// B124: the profile switch is recorded on the authoritative board, not only
// offered to the lossy Events queue.
func TestSwitchProfile_LandsOnStateBoard(t *testing.T) {
	h := newSwitchHarness(t, rollbackConfig(), nil)
	h.waitBuilt(t, "a", 1)

	h.cmds.In <- events.CmdSwitchProfile{Name: "alt"}
	e := boardEntry(t, h.o, "ProfileSwitched(alt)", func(e events.Event) bool {
		return e.Kind == events.ProfileSwitched && e.Profile == "alt"
	})
	if e.Seq == 0 {
		t.Fatal("board entry carries no Seq")
	}
}

// B124: after a failed reload the orchestrator republishes the previous
// snapshot for itself AND hands a copy of it to the TUI through the board, so
// the TUI stops showing (and editing on top of) a config nothing runs.
func TestReloadProfile_FailureHandsRunningSnapshotBackToTUI(t *testing.T) {
	h := newSwitchHarness(t, testConfig([]string{"a"}), map[string]bool{"c": true})
	h.waitBuilt(t, "a", 1)
	before := h.o.Config()

	next := before.Clone()
	next.Clients["c"] = config.ClientSpec{RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10009}
	next.Profiles["p"] = []string{"a", "c"}
	h.cmds.In <- events.CmdReloadProfile{Config: next}

	e := boardEntry(t, h.o, "ConfigApplied(rollback)", func(e events.Event) bool {
		return e.Kind == events.ConfigApplied
	})
	if e.Config == nil || e.Config == before {
		t.Fatalf("rollback must carry a private copy of the running snapshot, got %p (running %p)", e.Config, before)
	}
	if _, ok := e.Config.Clients["c"]; ok {
		t.Fatal("the handed-back snapshot still contains the rejected client")
	}
	if len(e.Config.Profiles["p"]) != len(before.Profiles["p"]) {
		t.Fatalf("handed-back profile p = %v, want the running %v", e.Config.Profiles["p"], before.Profiles["p"])
	}
}
