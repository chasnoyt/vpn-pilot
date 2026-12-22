package egressbridge

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

// newTestWatch builds a failWatch on a controllable clock and collects every
// finding it emits.
func newTestWatch(t *testing.T) (*failWatch, *[]events.ConfigFinding, *time.Time) {
	t.Helper()
	got := []events.ConfigFinding{}
	clock := time.Date(2026, 7, 31, 4, 0, 0, 0, time.UTC)
	w := newFailWatch("127.0.0.1:18080", "127.0.0.1:18082", 3*time.Second, func(f events.ConfigFinding) {
		got = append(got, f)
	})
	w.now = func() time.Time { return clock }
	return w, &got, &clock
}

func TestFailWatch_SingleFailureIsNotAFinding(t *testing.T) {
	w, got, clock := newTestWatch(t)
	for i := 0; i < failBurst-1; i++ {
		w.noteFailure("api.anthropic.com:443")
		*clock = clock.Add(100 * time.Millisecond)
	}
	if len(*got) != 0 {
		t.Fatalf("below the burst threshold the watch must stay silent, got %d finding(s): %+v", len(*got), *got)
	}
}

func TestFailWatch_BurstRaisesWarnOnce(t *testing.T) {
	w, got, clock := newTestWatch(t)
	for i := 0; i < failBurst; i++ {
		w.noteFailure("api.anthropic.com:443")
		*clock = clock.Add(100 * time.Millisecond)
	}
	if len(*got) != 1 {
		t.Fatalf("expected exactly one finding for one burst, got %d: %+v", len(*got), *got)
	}
	f := (*got)[0]
	if f.Level != events.SevWarn {
		t.Errorf("level = %v, want SevWarn", f.Level)
	}
	if f.Field != FailClosedField {
		t.Errorf("field = %q, want %q", f.Field, FailClosedField)
	}
	// Message carries facts (INFO role), Suggestion carries the action (CTA
	// role) — .claude/rules/ui-attention.md. A CTA verb in Message means the
	// two slots have been merged again.
	if !strings.Contains(f.Message, "18080") || !strings.Contains(f.Message, "18082") {
		t.Errorf("message must name both the listener and the upstream: %q", f.Message)
	}
	if !strings.Contains(f.Message, "api.anthropic.com:443") {
		t.Errorf("message must name the latest target: %q", f.Message)
	}
	if strings.TrimSpace(f.Suggestion) == "" {
		t.Error("suggestion (the header CTA) must not be empty")
	}

	// A further failure inside the cooldown at the same level is not new
	// information and must not re-raise.
	*clock = clock.Add(time.Second)
	w.noteFailure("api.anthropic.com:443")
	if len(*got) != 1 {
		t.Fatalf("repeat at the same level inside the cooldown must stay silent, got %d: %+v", len(*got), *got)
	}
}

func TestFailWatch_EscalationIgnoresCooldown(t *testing.T) {
	w, got, clock := newTestWatch(t)
	for i := 0; i < failBurst; i++ {
		w.noteFailure("api.anthropic.com:443")
		*clock = clock.Add(10 * time.Millisecond)
	}
	if len(*got) != 1 || (*got)[0].Level != events.SevWarn {
		t.Fatalf("setup: expected one SevWarn, got %+v", *got)
	}
	// Drive the same window up to the blackout rate, still far inside the
	// 10-minute cooldown. Waiting it out while traffic is already dead is the
	// failure mode this finding exists to report.
	for i := len(w.fails); i < failBlackoutBurst; i++ {
		w.noteFailure("chatgpt.com:443")
		*clock = clock.Add(10 * time.Millisecond)
	}
	if len(*got) != 2 {
		t.Fatalf("escalation must emit despite the cooldown, got %d finding(s): %+v", len(*got), *got)
	}
	if lvl := (*got)[1].Level; lvl != events.SevError {
		t.Errorf("escalated level = %v, want SevError", lvl)
	}
	if !strings.Contains((*got)[1].Message, "2 distinct target(s)") {
		t.Errorf("message must report distinct targets, got %q", (*got)[1].Message)
	}
}

func TestFailWatch_SuccessDrainsAndClears(t *testing.T) {
	w, got, clock := newTestWatch(t)
	for i := 0; i < failBurst; i++ {
		w.noteFailure("api.anthropic.com:443")
		*clock = clock.Add(10 * time.Millisecond)
	}
	if len(*got) != 1 {
		t.Fatalf("setup: expected one finding, got %+v", *got)
	}

	// A success while the window is still full is not recovery yet.
	w.noteSuccess()
	if len(*got) != 1 {
		t.Fatalf("clear must wait for the window to drain, got %d: %+v", len(*got), *got)
	}

	// Past the window the failures age out; the next served request clears.
	*clock = clock.Add(failWindow + time.Second)
	w.noteSuccess()
	if len(*got) != 2 {
		t.Fatalf("expected a clear once the window drained, got %d: %+v", len(*got), *got)
	}
	if lvl := (*got)[1].Level; lvl != events.SevInfo {
		t.Errorf("clear level = %v, want SevInfo (the upsert-clear signal)", lvl)
	}
	if (*got)[1].Field != FailClosedField {
		t.Errorf("clear must upsert the same Field, got %q", (*got)[1].Field)
	}

	// Clearing twice would put a resolved finding back on the queue.
	w.noteSuccess()
	if len(*got) != 2 {
		t.Fatalf("clear must be idempotent, got %d: %+v", len(*got), *got)
	}
}

// A silent bridge must never clear: "no refusals lately" is equally true when
// the consumer has given up, and reporting recovery that did not happen is
// worse than holding a stale alert.
func TestFailWatch_SilenceAloneDoesNotClear(t *testing.T) {
	w, got, clock := newTestWatch(t)
	for i := 0; i < failBurst; i++ {
		w.noteFailure("api.anthropic.com:443")
		*clock = clock.Add(10 * time.Millisecond)
	}
	*clock = clock.Add(2 * failWindow)
	if len(*got) != 1 {
		t.Fatalf("elapsed time alone must not emit anything, got %d: %+v", len(*got), *got)
	}
	if !w.raised {
		t.Error("the finding must stay outstanding until served traffic proves recovery")
	}
}

func TestFailWatch_WindowPrunesOldFailures(t *testing.T) {
	w, got, clock := newTestWatch(t)
	// Four failures, then a gap longer than the window, then four more: neither
	// group reaches the threshold on its own and they must not be summed.
	for i := 0; i < failBurst-1; i++ {
		w.noteFailure("a:443")
		*clock = clock.Add(time.Second)
	}
	*clock = clock.Add(failWindow + time.Second)
	for i := 0; i < failBurst-1; i++ {
		w.noteFailure("b:443")
		*clock = clock.Add(time.Second)
	}
	if len(*got) != 0 {
		t.Fatalf("failures either side of the window must not accumulate, got %d: %+v", len(*got), *got)
	}
}

func TestFailWatch_NilWatchIsInert(t *testing.T) {
	var w *failWatch
	w.noteFailure("api.anthropic.com:443") // must not panic
	w.noteSuccess()
}
