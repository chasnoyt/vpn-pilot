package orchestrator

import (
	"context"
	"time"

	"singbox-watchdog/internal/egress"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

// startDirectEgressLoop launches the periodic direct-egress canary probe
// goroutine: system DNS resolve + plain TCP dial of a neutral host,
// deliberately WITHOUT any proxy — the machine property an app that ignores
// HTTP(S)_PROXY experiences (the B114/pxpipe per-app DNS-timeout class).
// Returns a channel the orchestrator pushes the active profile name into on
// switch, or nil when the probe is disabled in config (egress.direct.enabled).
//
// Observation-only: never blocks traffic, restarts clients, or changes routing
// state. Emits events.DirectEgressChecked on every tick (alive or dead) and
// logs only on alive<->dead transitions so a permanently-dead direct path on a
// tunnel profile does not spam the log every interval.
func (o *Orchestrator) startDirectEgressLoop(ctx context.Context, profile string) chan<- string {
	if o.cfg() == nil || !o.cfg().Egress.Direct.Enabled {
		return nil
	}
	d := o.cfg().Egress.Direct
	prober := egress.NewDirectProber(d.Host, d.Timeout)
	interval := d.Interval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	updates := make(chan string, 1)
	go func() {
		active := profile
		state := &directEgressState{}
		emit := func() {
			if o.uplinkOffline() {
				return // a direct probe without an uplink measures the outage, not the route
			}
			// Probe budget: one DNS stage + one TCP stage + slack.
			pctx, cancel := context.WithTimeout(ctx, 2*prober.Timeout+time.Second)
			res := prober.Probe(pctx)
			cancel()
			o.publishDirectEgress(active, res, state)
		}
		emit()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		uw := o.newUplinkWatch()
		uplinkCh := uw.arm()
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-updates:
				if p != "" {
					active = p
				}
				// Re-probe immediately: a profile switch can change whether the
				// default route is captured (tunnel vs proxy-only), which is
				// exactly the property this probe measures.
				emit()
			case <-ticker.C:
				emit()
			case <-uplinkCh:
				if uw.resumed() {
					emit()
				}
				uplinkCh = uw.arm()
			}
		}
	}()
	return updates
}

// directEgressState tracks the last probe verdict so transitions (and only
// transitions) are logged.
type directEgressState struct {
	seen  bool
	alive bool
}

// publishDirectEgress emits the DirectEgressChecked event (non-blocking, like
// every observation publisher) and logs alive<->dead transitions.
func (o *Orchestrator) publishDirectEgress(profile string, res egress.DirectResult, state *directEgressState) {
	select {
	case o.bus.Events <- events.Event{Kind: events.DirectEgressChecked, At: time.Now(), Profile: profile, DirectEgress: res.ToEvent()}:
	default:
	}
	alive := res.Alive()
	switch {
	case (!state.seen || state.alive) && !alive:
		msg := "direct egress DEAD (" + res.Cause + "): apps ignoring HTTP(S)_PROXY have no internet on this host"
		if res.Err != "" {
			msg += " — " + res.Err
		}
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "", msg)
	case state.seen && !state.alive && alive:
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			"direct egress recovered: unproxied apps reach the internet again")
	}
	state.seen = true
	state.alive = alive
}
