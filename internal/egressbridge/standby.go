package egressbridge

import (
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

// Standby front: a second, floating listener on a well-known address that a
// DIFFERENT process normally owns.
//
// Why it exists. A consumer's HTTP(S)_PROXY holds exactly one host:port, so
// whoever owns that socket is a single point of failure by construction — the
// client cannot fail over on its own (node/undici understands neither a proxy
// list nor a PAC file). The only way to give that one address redundancy is to
// have two independent processes able to serve it, so the survivor answers.
// Here the pair is deliberately diverse: a daemon-supervised node bridge that
// survives watchdog restarts, and this Go front that survives node's own
// failures. Same address, unrelated failure causes.
//
// Ownership rule: bind whenever the address is free. "Not owning it" is the
// healthy steady state and is therefore silent — no alert, no backoff ramp.
// The preferred owner gets it back through the beacon (see below), never
// through us politely refusing to serve a dead port.
//
// Handback: while serving, the standby polls OwnerBeacon — the preferred
// owner's OWN address, which only it can hold. HandbackAfter consecutive live
// answers mean the owner is back and merely cannot bind because we hold the
// shared address, so we close the listener and let it take over. Established
// tunnels survive that: after Hijack the http.Server no longer tracks the
// connection, so closing the listener stops new accepts without cutting live
// flows.
//
// Anti-flap: an owner that answers its beacon but never claims the shared
// address would make us hand back and immediately retake it forever. Two quick
// retakes and the standby stops handing back for handbackSuppress, keeping the
// port served instead of flapping it.

const (
	// defaultProbeInterval paces both the bind attempt and the beacon poll.
	// One second is the takeover budget: the whole point of this front is that
	// the gap after the owner dies is ~1s rather than the 5-9s a daemon
	// supervisor needs to respawn it.
	defaultProbeInterval = time.Second
	// defaultHandbackAfter is how many consecutive live beacon answers prove
	// the owner is back. Three at a 1s cadence outlasts a beacon that answers
	// mid-startup, before the owner is actually ready to bind.
	defaultHandbackAfter = 3
	// beaconDialTimeout bounds one beacon probe. The beacon is loopback, so
	// anything slower is a wedged owner, which counts as absent.
	beaconDialTimeout = 500 * time.Millisecond
	// retakeWindow / retakeLimit / handbackSuppress are the anti-flap rule: two
	// handbacks that we take back within retakeWindow mean the owner is not
	// actually claiming the address, so stop offering it for a while.
	retakeWindow     = 10 * time.Second
	retakeLimit      = 2
	handbackSuppress = 10 * time.Minute
)

// StandbyOptions configures the floating front. Options carries the same
// upstream/fallback/hold-through policy as the primary bridge — the standby is
// the same proxy on a different address, not a different route.
type StandbyOptions struct {
	Options
	// OwnerBeacon is the preferred owner's own host:port. Empty disables
	// handback: the standby then keeps the shared address until it dies.
	OwnerBeacon string
	// ProbeInterval paces bind attempts and beacon polls. <=0 uses the default.
	ProbeInterval time.Duration
	// HandbackAfter is the count of consecutive live beacon answers that
	// triggers a handback. <=0 uses the default.
	HandbackAfter int
}

func (o StandbyOptions) probeInterval() time.Duration {
	if o.ProbeInterval <= 0 {
		return defaultProbeInterval
	}
	return o.ProbeInterval
}

func (o StandbyOptions) handbackAfter() int {
	if o.HandbackAfter <= 0 {
		return defaultHandbackAfter
	}
	return o.HandbackAfter
}

// dialBeacon reports whether the preferred owner answers on its own address.
// A TCP connect is the whole test on purpose: the beacon proves the process is
// alive and accepting, which is exactly the condition under which it can bind
// the shared address. Package var so tests substitute it.
var dialBeacon = func(ctx context.Context, addr string) bool {
	d := net.Dialer{Timeout: beaconDialTimeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// RunStandby serves opts.Listen whenever no other process holds it, handing it
// back when the preferred owner returns. Blocks until ctx is cancelled; a
// no-op when Listen is empty.
func RunStandby(ctx context.Context, opts StandbyOptions, log zerolog.Logger, bus *events.Bus) {
	if opts.Listen == "" {
		return
	}
	s := &standby{opts: opts, log: log, bus: bus}
	s.loop(ctx)
}

type standby struct {
	opts StandbyOptions
	log  zerolog.Logger
	bus  *events.Bus

	// Anti-flap state: when the last handback happened and how many times we
	// retook the address right after one.
	lastHandback  time.Time
	quickRetakes  int
	suppressUntil time.Time
}

func (s *standby) loop(ctx context.Context) {
	interval := s.opts.probeInterval()
	for {
		if ctx.Err() != nil {
			return
		}
		ln, err := Listen(s.opts.Options)
		if err != nil {
			// The address is taken — the normal, healthy state. Deliberately
			// silent: an alert here would fire for as long as everything works.
			if !sleep(ctx, interval) {
				return
			}
			continue
		}
		s.noteTakeover()
		if !s.serveUntilHandback(ctx, ln) || ctx.Err() != nil {
			continue
		}
		// Handback grace: without it the loop would re-bind the address it just
		// released within one probe, win the race against the owner every time,
		// and the handback would be theatre. The owner gets handbackAfter ticks
		// to claim what it asked for; if it does not, the next iteration takes
		// the address back (and noteTakeover counts that toward anti-flap).
		s.lastHandback = time.Now()
		if !sleep(ctx, s.handbackGrace()) {
			return
		}
	}
}

// handbackGrace is how long the released address is left alone for its owner
// to claim. Expressed in probe ticks so a compressed test cadence scales it.
func (s *standby) handbackGrace() time.Duration {
	return time.Duration(s.opts.handbackAfter()) * s.opts.probeInterval()
}

// noteTakeover logs the takeover and folds it into the anti-flap counters.
func (s *standby) noteTakeover() {
	now := time.Now()
	if !s.lastHandback.IsZero() && now.Sub(s.lastHandback) <= retakeWindow {
		s.quickRetakes++
		if s.quickRetakes >= retakeLimit && s.suppressUntil.Before(now) {
			s.suppressUntil = now.Add(handbackSuppress)
			logger.Forward(s.log, s.bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("egress bridge standby: %s was handed back %d times and not claimed — holding it for %s instead of flapping",
					s.opts.Listen, s.quickRetakes, handbackSuppress))
		}
	} else {
		s.quickRetakes = 0
	}
	logger.Forward(s.log, s.bus, events.LvlWarn, events.SrcSupervisor, "",
		fmt.Sprintf("egress bridge standby: took over %s — its usual owner is not listening; consumers keep their egress through this watchdog",
			s.opts.Listen))
}

// serveUntilHandback serves the shared address until ctx ends or the beacon
// says the owner is back. Reports whether it stopped because of a handback
// (as opposed to shutdown or a listener error).
func (s *standby) serveUntilHandback(ctx context.Context, ln net.Listener) bool {
	serveCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var released atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		if !s.waitForOwner(serveCtx) {
			return
		}
		released.Store(true)
		// Closing the listener stops new accepts; hijacked CONNECT tunnels are
		// no longer tracked by http.Server, so live flows drain on their own.
		_ = ln.Close()
	}()

	_ = Serve(serveCtx, ln, s.opts.Options, s.log, s.bus)
	cancel()
	<-done
	return released.Load()
}

// waitForOwner blocks until the beacon answers handbackAfter times in a row,
// reporting true when the address should be handed back. Returns false when
// the context ends, handback is disabled (no beacon), or handback is currently
// suppressed by the anti-flap rule.
func (s *standby) waitForOwner(ctx context.Context) bool {
	if s.opts.OwnerBeacon == "" {
		<-ctx.Done()
		return false
	}
	interval := s.opts.probeInterval()
	need := s.opts.handbackAfter()
	alive := 0
	for {
		if !sleep(ctx, interval) {
			return false
		}
		if !dialBeacon(ctx, s.opts.OwnerBeacon) {
			alive = 0
			continue
		}
		alive++
		if alive < need {
			continue
		}
		if time.Now().Before(s.suppressUntil) {
			alive = 0
			continue
		}
		logger.Forward(s.log, s.bus, events.LvlInfo, events.SrcSupervisor, "",
			fmt.Sprintf("egress bridge standby: %s answers again — releasing %s back to it (live tunnels keep running)",
				s.opts.OwnerBeacon, s.opts.Listen))
		return true
	}
}

// sleep waits d or until ctx ends; false means the context ended.
func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
