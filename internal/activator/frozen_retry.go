package activator

import (
	"fmt"
	"time"

	"singbox-watchdog/internal/config"
)

// Frozen is not terminal (B176, owner 2026-10-05). A client that hit
// supervisor.max_restarts within restart_window used to wait for a manual
// restart forever: 2026-10-04 an OpenVPN client froze after its server stopped
// answering for a few minutes and stayed down for 25 hours. Now a frozen
// client makes ONE attempt after a wait that grows along the Fibonacci series
// (1m, 1m, 2m, 3m, 5m, 8m, …), capped at supervisor.frozen_retry_max. A failed
// attempt re-freezes it with the next wait; staying Up for restart_window ends
// the series (a client that comes Up and drops again keeps backing off); a
// manual restart tries at once and starts the series over. A negative cap
// keeps the old terminal Frozen. The series is one row of the failure policy
// (failure_policy.go).

// frozenRetryBase is the unit of the series. A package var so tests can shrink
// it; activators copy it at construction.
var frozenRetryBase = time.Minute

// frozenRetryDelay returns the wait before the n-th (1-based) attempt of a
// frozen series: base × Fib(n), capped at max.
func frozenRetryDelay(n int, base, max time.Duration) time.Duration {
	prev, cur := 0, 1 // Fib(0), Fib(1)
	for i := 1; i < n; i++ {
		prev, cur = cur, prev+cur
		if time.Duration(cur)*base >= max {
			return max
		}
	}
	if d := time.Duration(cur) * base; d < max {
		return d
	}
	return max
}

// frozenSeries is one activator's run of frozen retries. Touched only by the
// activator's loop goroutine.
type frozenSeries struct {
	base   time.Duration
	max    time.Duration // negative: no automatic attempts
	stable time.Duration // Up this long ends the series
	active bool
	n      int // attempts scheduled in this series
}

func newFrozenSeries(max, stable time.Duration) frozenSeries {
	if max == 0 {
		max = config.DefaultFrozenRetryMax
	}
	return frozenSeries{base: frozenRetryBase, max: max, stable: stable}
}

// next enters (or continues) the series and returns the wait before its next
// attempt; auto is false when automatic attempts are off.
func (s *frozenSeries) next() (wait time.Duration, auto bool) {
	s.active = true
	if s.max < 0 {
		return 0, false
	}
	s.n++
	return frozenRetryDelay(s.n, s.base, s.max), true
}

func (s *frozenSeries) end() { s.active, s.n = false, 0 }

// stableTimer arms the "Up long enough" check while a series runs; the channel
// is nil (never fires) otherwise. stop must be called.
func (s *frozenSeries) stableTimer() (fire <-chan time.Time, stop func()) {
	if !s.active {
		return nil, func() {}
	}
	t := time.NewTimer(s.stable)
	return t.C, func() { t.Stop() }
}

// note is the log tail for entering the series; key is the TUI restart hotkey
// for this activator ([n] focused client, [o] routing owner).
func (s *frozenSeries) note(wait time.Duration, key string) string {
	return fmt.Sprintf("next attempt in %s, then less and less often (Fibonacci, at most every %s); restart %s tries now",
		wait, s.max, key)
}
