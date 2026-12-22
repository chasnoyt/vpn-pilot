package process

import (
	"testing"
	"time"
)

// ---- RollingWindow ----

func TestRollingWindow_Empty(t *testing.T) {
	w := NewRollingWindow(3, time.Minute)
	now := time.Now()
	if w.Tripped(now) {
		t.Error("new window should not be tripped")
	}
	if w.Count(now) != 0 {
		t.Errorf("new window count = %d, want 0", w.Count(now))
	}
}

func TestRollingWindow_TripsAtMax(t *testing.T) {
	const max = 3
	w := NewRollingWindow(max, time.Minute)
	now := time.Now()

	for i := 0; i < max-1; i++ {
		w.Record(now)
		if w.Tripped(now) {
			t.Errorf("should not trip after %d records (max=%d)", i+1, max)
		}
	}
	w.Record(now)
	if !w.Tripped(now) {
		t.Errorf("should trip after %d records", max)
	}
}

func TestRollingWindow_Reset(t *testing.T) {
	w := NewRollingWindow(2, time.Minute)
	now := time.Now()
	w.Record(now)
	w.Record(now)
	if !w.Tripped(now) {
		t.Fatal("should be tripped before reset")
	}
	w.Reset()
	if w.Tripped(now) {
		t.Error("should not be tripped after reset")
	}
	if w.Count(now) != 0 {
		t.Errorf("count after reset = %d, want 0", w.Count(now))
	}
}

func TestRollingWindow_PrunesOldEntries(t *testing.T) {
	const max = 3
	window := 5 * time.Minute
	w := NewRollingWindow(max, window)

	// Add max records that are 10 minutes old (outside the window).
	old := time.Now().Add(-10 * time.Minute)
	for i := 0; i < max; i++ {
		w.Record(old)
	}

	now := time.Now()
	if w.Tripped(now) {
		t.Error("stale records should not cause trip")
	}
	if w.Count(now) != 0 {
		t.Errorf("stale count = %d, want 0", w.Count(now))
	}
}

func TestRollingWindow_CountOnlyInWindow(t *testing.T) {
	w := NewRollingWindow(10, 5*time.Minute)
	now := time.Now()

	w.Record(now.Add(-6 * time.Minute)) // outside window
	w.Record(now.Add(-4 * time.Minute)) // inside
	w.Record(now.Add(-1 * time.Minute)) // inside

	if got := w.Count(now); got != 2 {
		t.Errorf("count = %d, want 2", got)
	}
}

func TestRollingWindow_PartialExpiry(t *testing.T) {
	w := NewRollingWindow(3, 5*time.Minute)
	base := time.Now()

	w.Record(base.Add(-6 * time.Minute)) // expires
	w.Record(base.Add(-2 * time.Minute)) // stays
	w.Record(base)                       // stays

	if w.Tripped(base) {
		t.Error("should not trip: only 2 of 3 records are within window")
	}
	if got := w.Count(base); got != 2 {
		t.Errorf("count = %d, want 2", got)
	}
}

// ---- NextDelay ----

func TestNextDelay_Bounds(t *testing.T) {
	cases := []struct {
		attempt  int
		baseWant time.Duration // expected base before jitter
	}{
		{0, 1 * time.Second},
		{1, 2 * time.Second},
		{2, 4 * time.Second},
		{3, 8 * time.Second},
		{4, 16 * time.Second},
		{5, 30 * time.Second}, // capped at 30s (32s > cap)
		{16, 30 * time.Second},
		{100, 30 * time.Second},
	}
	const jitter = 0.20
	const iterations = 200

	for _, tc := range cases {
		lo := time.Duration(float64(tc.baseWant) * (1 - jitter))
		hi := time.Duration(float64(tc.baseWant) * (1 + jitter))
		for i := 0; i < iterations; i++ {
			d := NextDelay(tc.attempt)
			if d < 0 {
				t.Errorf("attempt=%d iter=%d: delay is negative (%v)", tc.attempt, i, d)
			}
			if d < lo || d > hi {
				t.Errorf("attempt=%d iter=%d: delay %v not in [%v, %v]",
					tc.attempt, i, d, lo, hi)
			}
		}
	}
}

func TestNextDelay_NeverNegative(t *testing.T) {
	for attempt := 0; attempt <= 20; attempt++ {
		for i := 0; i < 50; i++ {
			if d := NextDelay(attempt); d < 0 {
				t.Errorf("attempt=%d: got negative delay %v", attempt, d)
			}
		}
	}
}
