package process

import (
	"math/rand"
	"time"
)

// RollingWindow keeps the N most recent failure timestamps and tells whether
// the supervisor has exceeded `max` failures within `window`.
type RollingWindow struct {
	max     int
	window  time.Duration
	samples []time.Time
}

func NewRollingWindow(max int, window time.Duration) *RollingWindow {
	return &RollingWindow{max: max, window: window, samples: make([]time.Time, 0, max)}
}

func (r *RollingWindow) Record(now time.Time) {
	r.prune(now)
	r.samples = append(r.samples, now)
}

func (r *RollingWindow) Tripped(now time.Time) bool {
	r.prune(now)
	return len(r.samples) >= r.max
}

func (r *RollingWindow) Count(now time.Time) int {
	r.prune(now)
	return len(r.samples)
}

func (r *RollingWindow) Reset() {
	r.samples = r.samples[:0]
}

func (r *RollingWindow) prune(now time.Time) {
	cutoff := now.Add(-r.window)
	keep := r.samples[:0]
	for _, t := range r.samples {
		if t.After(cutoff) {
			keep = append(keep, t)
		}
	}
	r.samples = keep
}

// NextDelay returns min(30s, 2^attempt * base) with ±20% jitter.
func NextDelay(attempt int) time.Duration {
	const base = time.Second
	const cap = 30 * time.Second

	// clamp attempt to avoid int overflow on shift
	if attempt > 16 {
		attempt = 16
	}
	d := base << attempt
	if d > cap || d <= 0 {
		d = cap
	}
	jitter := (rand.Float64()*0.4 - 0.2) * float64(d)
	return d + time.Duration(jitter)
}
