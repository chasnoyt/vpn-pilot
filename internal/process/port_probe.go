package process

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strconv"
	"syscall"
	"time"
)

// DefaultDialTimeout bounds one TCP dial of the port probe.
//
// Raised 500ms -> 1500ms on 2026-07-30. The old value was picked so "an
// unreachable port doesn't back up the watcher past one polling cycle", but it
// also sat inside the tail of a *healthy* loopback accept: measured against a
// live Karing core (:3067), idle dials returned at median 1.5ms / p90 21ms /
// max 154ms. A core that merely got busy therefore crossed 500ms and the probe
// reported its listener as gone. 1500ms plus one confirmation retry
// (probeConfirmDelay) still fits well inside the 5s DefaultWatchInterval.
const DefaultDialTimeout = 1500 * time.Millisecond

// probeConfirmDelay / probeConfirmAttempts implement the debounce: one failed
// dial is a suspicion, not a verdict. The watcher re-dials after the delay and
// publishes LinkDown only when every attempt failed. A listener that is truly
// gone answers RST on both attempts (~1ms each), so the extra attempt costs
// nothing except in the case it changes the answer.
const probeConfirmAttempts = 2

// probeConfirmDelay is a var so tests can shrink it (same seam style as
// activator.attachProxyRecoveryWindow).
var probeConfirmDelay = 300 * time.Millisecond

// probeStaleTickDebt is the scheduling debt above which a Down verdict is not
// trusted.
//
// Measured 2026-07-30 on this box: a 1s-cadence sampler whose own loop is cheap
// overshot its sleep by up to 8s (67 ticks over 4.6h) while its dials returned
// in tens of ms. The host freezes every user-mode thread for seconds at a time —
// including the watchdog's own — so a probe taken across such a gap measures the
// freeze, not the listener. The listener is then blamed for the host's stall,
// which is how "karing proxy listener dropped" x27/day got written.
//
// This is the port-probe form of the rule the DNS probe already follows: a probe
// must not travel the path it measures, and when the channel is untrustworthy the
// verdict is Indeterminate rather than a guess (.claude/rules/guards-recovery.md,
// B112 canary). Only Down is suppressed: a successful connect is proof of life no
// matter how late it arrived.
var probeStaleTickDebt = time.Second

// wsaeconnrefused is WSAECONNREFUSED. Windows surfaces a refused connect as
// this raw winsock errno, and syscall.ECONNREFUSED there is an invented value
// that does NOT equal it — so the classifier checks both.
const wsaeconnrefused = syscall.Errno(10061)

// ProbeResult is the diagnosis of one dial, not just its verdict. Refused and
// TimedOut are the two failure modes a boolean conflated, and they call for
// opposite reactions:
//
//	Refused  — the stack answered RST: nothing holds the port. The listener
//	           really is gone (core restarted, inbound torn down). Restarting
//	           the client is the right CTA.
//	TimedOut — the SYN went unanswered for the whole timeout: the socket is
//	           still listening but its accept path is not draining the backlog
//	           (saturated core, starved goroutine, upstream stall). The socket
//	           will most likely answer again on its own; restarting anything is
//	           the wrong reflex.
//
// Attempts records how many dials the debounce spent reaching this verdict.
// Indeterminate marks a failed probe that arrived across a host stall (see
// probeStaleTickDebt): the watcher itself was not scheduled for LateBy, so the
// failure says nothing about the listener and no transition is published.
type ProbeResult struct {
	Up            bool
	Latency       time.Duration
	Refused       bool
	TimedOut      bool
	Attempts      int
	Indeterminate bool
	LateBy        time.Duration
	Err           error
}

// Describe renders the result the way a log line wants it. Kept separate from
// String() so callers can compose it into their own sentence.
func (r ProbeResult) Describe() string {
	switch {
	case r.Up:
		return fmt.Sprintf("answered in %s", shortLatency(r.Latency))
	case r.Indeterminate:
		return fmt.Sprintf("probe inconclusive: this host stalled the watcher for %s", shortLatency(r.LateBy))
	case r.Refused:
		return "refused the connection (nothing is listening)"
	case r.TimedOut:
		return fmt.Sprintf("did not accept within %s (socket still listening)", shortLatency(r.Latency))
	case r.Err != nil:
		return fmt.Sprintf("dial failed: %v", r.Err)
	default:
		return "did not answer"
	}
}

func (r ProbeResult) String() string { return r.Describe() }

// shortLatency renders sub-second dials in ms and the rest in seconds — an
// operator reads "12ms" and "1.5s", never "1.503281s".
func shortLatency(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Round(time.Millisecond)/time.Millisecond)
	}
	return fmt.Sprintf("%.1fs", d.Seconds())
}

// PortProbeSink receives the decisive ProbeResult for every published
// transition (including the initial state). It is the seam that lets a caller
// log *why* a port went down instead of only that it did. nil disables it.
type PortProbeSink func(ProbeResult)

// portProber is the test seam — production calls probeLoopback, tests
// substitute a scripted closure.
type portProber func(port int, timeout time.Duration) ProbeResult

// WatchPort polls 127.0.0.1:port and publishes link transitions. Semantics are
// identical to WatchAdapter: initial state published before the first tick, no
// duplicate emissions, channel closes when ctx is cancelled. Intervals <= 0
// fall back to DefaultWatchInterval. A Down verdict is debounced (see
// probeConfirmAttempts).
func WatchPort(ctx context.Context, port int, interval time.Duration) <-chan LinkState {
	return watchPortWith(ctx, port, interval, DefaultDialTimeout, probeLoopback, nil)
}

// WatchPortDiag is WatchPort plus the diagnosis of each published transition.
// Callers that surface the transition to a human (activators) use this so the
// message can say "refused" versus "stopped accepting", which are different
// incidents with different call-to-actions.
func WatchPortDiag(ctx context.Context, port int, interval time.Duration, sink PortProbeSink) <-chan LinkState {
	return watchPortWith(ctx, port, interval, DefaultDialTimeout, probeLoopback, sink)
}

func watchPortWith(ctx context.Context, port int, interval, dialTimeout time.Duration, probe portProber, sink PortProbeSink) <-chan LinkState {
	if interval <= 0 {
		interval = DefaultWatchInterval
	}
	out := make(chan LinkState, 4)

	// sample dials until it has a verdict: the first success wins immediately,
	// a failure is retried probeConfirmAttempts times before it counts as Down.
	sample := func() (LinkState, ProbeResult) {
		var last ProbeResult
		for i := 1; i <= probeConfirmAttempts; i++ {
			r := probe(port, dialTimeout)
			r.Attempts = i
			last = r
			if r.Up {
				return LinkUp, r
			}
			if i == probeConfirmAttempts {
				break
			}
			select {
			case <-ctx.Done():
				return LinkDown, r
			case <-time.After(probeConfirmDelay):
			}
		}
		return LinkDown, last
	}

	go func() {
		defer close(out)

		state, res := sample()
		if sink != nil {
			sink(res)
		}
		select {
		case out <- state:
		case <-ctx.Done():
			return
		}

		tick := time.NewTicker(interval)
		defer tick.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case firedAt := <-tick.C:
				// How long ago the ticker fired, i.e. how long this goroutine
				// went unscheduled. Immune to the watcher's own sampling cost:
				// a Ticker keeps its schedule and drops ticks while the
				// consumer is busy, so a tick received right after a slow
				// sample is fresh, not stale.
				late := time.Since(firedAt)
				next, r := sample()
				if next == LinkDown && late >= probeStaleTickDebt {
					r.Indeterminate = true
					r.LateBy = late
					if sink != nil {
						sink(r)
					}
					continue
				}
				if next == state {
					continue
				}
				state = next
				if sink != nil {
					sink(r)
				}
				select {
				case out <- state:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	return out
}

// probeLoopback dials 127.0.0.1:port once and classifies the outcome.
func probeLoopback(port int, timeout time.Duration) ProbeResult {
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	elapsed := time.Since(start)
	if err == nil {
		_ = conn.Close()
		return ProbeResult{Up: true, Latency: elapsed}
	}
	return classifyDialError(err, elapsed)
}

// classifyDialError splits a failed dial into "the port answered no" (RST) and
// "the port said nothing at all" (timeout). Timeout detection goes through
// net.Error.Timeout() rather than an errno so it holds on every platform;
// refusal checks both the portable constant and the raw winsock value.
func classifyDialError(err error, elapsed time.Duration) ProbeResult {
	res := ProbeResult{Latency: elapsed, Err: err}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		res.TimedOut = true
		return res
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == syscall.ECONNREFUSED || errno == wsaeconnrefused) {
		res.Refused = true
		return res
	}
	return res
}
