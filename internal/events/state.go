package events

import (
	"sort"
	"strings"
	"sync"
)

// StateBoard is the authoritative, latest-wins record of the supervisor state
// the TUI must converge on (B124): the active profile, the config snapshot
// the supervisor handed over, and the lifecycle state of sing-box and of
// every client.
//
// Why it exists: bus.Events is a best-effort queue. Producers never block on
// it (a stuck TUI must not stall the orchestrator), so when it is full they
// drop. That is fine for telemetry — the next probe or snapshot replaces a
// lost one — but not for transitions the UI has no other source for: a lost
// ProfileSwitched left the TUI on the old profile while routing had moved, a
// lost Running left a client row red forever. The board keeps the producer
// side non-blocking (a short mutex, a coalesced one-slot signal) and moves
// the guarantee to the consumer: whatever it missed on Events, the next
// Snapshot carries.
//
// Every recorded event gets a board-wide sequence number (Event.Seq). A
// consumer applies an event only if its Seq is newer than the last one it
// applied for the same key, so the Events copy and the Snapshot copy of the
// same transition are applied once, in order, and a late stale event can
// never roll a key back.
type StateBoard struct {
	mu      sync.Mutex
	seq     uint64
	entries map[string]Event
	changed chan struct{}
}

// NewStateBoard returns an empty board.
func NewStateBoard() *StateBoard {
	return &StateBoard{entries: map[string]Event{}, changed: make(chan struct{}, 1)}
}

// maxClearedAlerts bounds the withdrawn alerts the board remembers. An alert
// Field can carry a PID, so the number of distinct ones is not fixed, and a
// consumer needs a withdrawal only until its next snapshot.
const maxClearedAlerts = 64

// alertKey is the identity the TUI gives an alert: Field plus Client, ignoring
// case.
func alertKey(field, client string) string {
	return "alert:" + strings.ToLower(strings.TrimSpace(field)) + "\x00" + strings.ToLower(strings.TrimSpace(client))
}

// StateKey names the board slot an event occupies; ok=false for events that
// are not state (periodic probes and telemetry snapshots) and stay
// best-effort.
func StateKey(e Event) (key string, ok bool) {
	switch e.Kind {
	case ProfileSwitched:
		return "profile", true
	case ConfigApplied:
		// A snapshot that also moves the config file keeps its own slot: a
		// later path-less snapshot (a reload rollback) must supersede the
		// config without losing the fact that the file moved.
		if e.ConfigPath != "" {
			return "config-file", true
		}
		return "config", true
	case Starting, Running, Exited, Restarting, Frozen, Shutdown, ConfigError, ClientUnavailable:
		// Client "" is sing-box / the supervisor itself.
		return "state:" + e.Client, true
	case TunnelDataChecked:
		// Emitted on change only, so a dropped send must not leave the card on
		// the previous verdict.
		return "tunnel-data:" + e.TunnelData.Client, true
	case RuntimeAlert:
		// Raised once and withdrawn once: a dropped raise hides the fault, a
		// dropped withdrawal leaves its chip up for good.
		return alertKey(e.RuntimeAlert.Field, e.RuntimeAlert.Client), true
	case ConfigChecked:
		return "config-checked", true
	case TraceURLChecked:
		// The TUI shows the trace as running until this answer arrives.
		return "trace-url", true
	}
	return "", false
}

// Record stamps a state event with the next sequence number, stores it as the
// latest value of its key and signals Changed. Non-state events are returned
// unchanged and not stored. Never blocks beyond the board's own mutex.
func (b *StateBoard) Record(e Event) Event {
	key, ok := StateKey(e)
	if !ok {
		return e
	}
	b.mu.Lock()
	b.seq++
	e.Seq = b.seq
	b.entries[key] = e
	if e.Kind == RuntimeAlert && e.RuntimeAlert.Level < SevWarn {
		b.settleClearedAlert(e.RuntimeAlert)
	}
	b.mu.Unlock()
	select {
	case b.changed <- struct{}{}:
	default: // a signal is already pending; the consumer will read everything
	}
	return e
}

// settleClearedAlert bounds the alert slots after f was withdrawn. A withdrawal
// without a Client covers the Field on every client, so the slots it covers go;
// beyond maxClearedAlerts the oldest withdrawal is forgotten. Active alerts
// stay. The caller holds b.mu.
func (b *StateBoard) settleClearedAlert(f ConfigFinding) {
	everyClient := alertKey(f.Field, "")
	covers := strings.TrimSpace(f.Client) == ""
	cleared, oldest := 0, ""
	for key, e := range b.entries {
		if e.Kind != RuntimeAlert {
			continue
		}
		if covers && key != everyClient && strings.HasPrefix(key, everyClient) {
			delete(b.entries, key)
			continue
		}
		if e.RuntimeAlert.Level >= SevWarn {
			continue
		}
		cleared++
		if oldest == "" || e.Seq < b.entries[oldest].Seq {
			oldest = key
		}
	}
	if cleared > maxClearedAlerts {
		delete(b.entries, oldest)
	}
}

// Snapshot returns the latest event of every key, oldest first. The caller
// owns the slice; the events are copies (a ConfigApplied Config is shared
// read-only and must be adopted, not mutated, by exactly one consumer).
func (b *StateBoard) Snapshot() []Event {
	b.mu.Lock()
	out := make([]Event, 0, len(b.entries))
	for _, e := range b.entries {
		out = append(out, e)
	}
	b.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return out
}

// Changed is signalled (coalesced, capacity 1) after every Record. A nil
// board returns a nil channel, which blocks forever in a select.
func (b *StateBoard) Changed() <-chan struct{} {
	if b == nil {
		return nil
	}
	return b.changed
}

// Publish is how producers emit an event. A state event (see StateKey) is
// first recorded on the board — from then on it cannot be lost — and then
// offered to Events without blocking, exactly as before, so ordering with the
// surrounding log lines and every existing Events consumer are unchanged.
// Any other event is only offered to Events (best-effort telemetry).
func (b *Bus) Publish(e Event) {
	if b.State != nil {
		e = b.State.Record(e)
	}
	select {
	case b.Events <- e:
	default:
	}
}
