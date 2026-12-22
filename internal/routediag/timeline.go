package routediag

import (
	"strings"
	"time"
)

// TimelineCapacity is the ring-buffer depth: 60 samples corresponds to
// about 5 minutes at the controlSnapshotInterval cadence. The buffer is
// short on purpose — the timeline answers "what happened recently" not
// "what happened at lunchtime".
const TimelineCapacity = 60

// RouteWinner is one observation of who owns the IPv4 default route
// (best-metric 0.0.0.0/0) at a given moment. Storing the metric helps
// the UI explain WHY ownership shifted (a competing client's metric
// dropped below sing-box's, or vice versa).
type RouteWinner struct {
	At              time.Time
	InterfaceAlias  string
	InterfaceIndex  int
	NextHop         string
	RouteMetric     int
	InterfaceMetric int
}

// TotalMetric returns the same combined metric Route.TotalMetric uses,
// so the timeline label can match what the rest of the UI shows.
func (w RouteWinner) TotalMetric() int {
	return w.RouteMetric + w.InterfaceMetric
}

// Timeline is a ring buffer of distinct route-winner transitions. A new
// snapshot only adds a sample when ownership actually changes — repeated
// observations of the same winner do not consume a slot, so the buffer
// always shows real transitions rather than refresh ticks.
type Timeline struct {
	samples []RouteWinner
}

// Record evaluates the snapshot and appends a transition entry when the
// winner has changed since the last recorded sample. Returns true when a
// new entry was added (useful for tests / log-emit triggers).
func (t *Timeline) Record(snap Snapshot, now time.Time) bool {
	winner, ok := pickIPv4Winner(snap)
	if !ok {
		return false
	}
	winner.At = now
	if last, has := t.last(); has && winnerEqual(last, winner) {
		return false
	}
	t.samples = append(t.samples, winner)
	if len(t.samples) > TimelineCapacity {
		// Drop the oldest sample. We retain a stable underlying slice to
		// avoid repeatedly reallocating once steady-state is reached.
		copy(t.samples, t.samples[1:])
		t.samples = t.samples[:TimelineCapacity]
	}
	return true
}

// Recent returns up to n most-recent samples in chronological order
// (oldest first). When the buffer holds fewer than n, Recent returns
// everything it has.
func (t *Timeline) Recent(n int) []RouteWinner {
	if n <= 0 || len(t.samples) == 0 {
		return nil
	}
	if n >= len(t.samples) {
		out := make([]RouteWinner, len(t.samples))
		copy(out, t.samples)
		return out
	}
	out := make([]RouteWinner, n)
	copy(out, t.samples[len(t.samples)-n:])
	return out
}

// Len reports how many distinct winners the timeline has recorded.
func (t *Timeline) Len() int { return len(t.samples) }

// Reset clears the timeline. Use during profile switches if the previous
// owner history would mislead the user about the new profile.
func (t *Timeline) Reset() { t.samples = t.samples[:0] }

func (t *Timeline) last() (RouteWinner, bool) {
	if len(t.samples) == 0 {
		return RouteWinner{}, false
	}
	return t.samples[len(t.samples)-1], true
}

// pickIPv4Winner returns the best-metric 0.0.0.0/0 route in the
// snapshot. We focus on IPv4 because Windows users almost always hit v4
// first, and a separate IPv6 timeline would double the visual budget
// without doubling the diagnostic value.
func pickIPv4Winner(snap Snapshot) (RouteWinner, bool) {
	var best *Route
	for i := range snap.DefaultRoutes {
		r := &snap.DefaultRoutes[i]
		if r.DestinationPrefix != "0.0.0.0/0" {
			continue
		}
		if best == nil || r.TotalMetric() < best.TotalMetric() {
			best = r
		}
	}
	if best == nil {
		return RouteWinner{}, false
	}
	return RouteWinner{
		InterfaceAlias:  best.InterfaceAlias,
		InterfaceIndex:  best.InterfaceIndex,
		NextHop:         best.NextHop,
		RouteMetric:     best.RouteMetric,
		InterfaceMetric: best.InterfaceMetric,
	}, true
}

func winnerEqual(a, b RouteWinner) bool {
	return strings.EqualFold(a.InterfaceAlias, b.InterfaceAlias) &&
		a.InterfaceIndex == b.InterfaceIndex &&
		a.RouteMetric == b.RouteMetric &&
		a.InterfaceMetric == b.InterfaceMetric
}
