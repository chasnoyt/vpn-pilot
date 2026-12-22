package tunnelhealth

import (
	"context"
	"fmt"
	"sync"
	"time"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/process"
)

// adapterPollInterval is the cadence at which each watcher polls
// net.Interfaces() to spot LinkUp / LinkDown transitions on the tunnel
// underlay adapter. 5s mirrors dnscleanup.watchInterval — fast enough
// for an operator to notice within one breath, slow enough not to thrash
// the OS.
const adapterPollInterval = 5 * time.Second

// watchAdapterUpFn is the link-state source (test seam).
var watchAdapterUpFn = process.WatchAdapterUp

// linkUpGrace is the delay between LinkUp and the probe. The VPN client
// raises the OS link as soon as the driver attaches, but the L4
// handshake (TLS, IKE, etc.) finishes seconds later. Without a grace
// period we would constantly probe a tunnel that is mid-handshake and
// declare it zombie. 15s matches the longer of typical OpenVPN /
// AnyConnect handshake-completion windows.
var linkUpGrace = 15 * time.Second

// Start runs the event-driven tunnel-health watcher. It performs an
// immediate startup probe across every supplied client, then launches
// one goroutine per client to react to subsequent LinkUp / LinkDown
// transitions on its adapter.
//
// On LinkUp transition (after the initial state publish):
//   - the watcher cancels any pending probe for this client
//   - schedules a fresh probe after linkUpGrace
//   - the probe drives the recovery state machine if a zombie is found
//
// On LinkDown transition:
//   - the watcher cancels any pending probe
//   - clears any active tunnel-health alert for this client via the bus
//   - resets the recovery attempt counter (a tunnel that goes down is
//     considered a deliberate disconnect, not a zombie; when it returns
//     LinkUp we want a fresh 3-step recovery budget)
//
// Returns once ctx is cancelled and every per-adapter goroutine has
// exited. Intended to be run inside an errgroup.Group.
//
// Bus is used for EMISSION only (RuntimeAlert upsert/clear). The watcher
// does NOT subscribe to bus.Events because the bus is a single-consumer
// channel owned by the UI. Adapter state changes are observed directly
// via process.WatchAdapterUp, which gives us per-client LinkUp/LinkDown
// signals equivalent to events.Running / events.ClientUnavailable
// without competing with the UI for the channel.
func (g *Guard) Start(ctx context.Context, bus *events.Bus, clients []TunnelClient) error {
	if elevated, err := g.elevatedFn(); err == nil && !elevated {
		g.log(LevelWarn, fmt.Sprintf("%s: process is NOT elevated — runtime watcher skipped (recovery would fail anyway)", logPrefix))
		return nil
	}
	if len(clients) == 0 {
		return nil
	}

	g.log(LevelInfo, fmt.Sprintf("%s: starting runtime watcher for %d tunnel client(s)", logPrefix, len(clients)))
	triggers := g.register(clients)

	// Startup probe — runs synchronously before we hand control to the
	// per-adapter watchers. This catches the typical scenario where the
	// previous watchdog session left a zombie tunnel that the OS is
	// still reporting as Up.
	g.startupProbe(ctx, bus, clients)

	var wg sync.WaitGroup
	for _, c := range clients {
		wg.Add(1)
		go g.watchOne(ctx, bus, c, triggers[c.Adapter], &wg)
	}
	wg.Wait()
	return nil
}

// startupProbe is the synchronous one-shot probe at watchdog start. It
// is a thin wrapper around probeOnce() called for each client in turn —
// keeping the existing semantic of CheckAndRecover while routing all
// recovery decisions through the new state machine.
func (g *Guard) startupProbe(ctx context.Context, bus *events.Bus, clients []TunnelClient) {
	g.log(LevelInfo, fmt.Sprintf("%s: startup probe across %d tunnel client(s)", logPrefix, len(clients)))
	for _, c := range clients {
		if ctx.Err() != nil {
			return
		}
		g.probeOnce(ctx, bus, c)
	}
}

// watchOne owns one adapter: it decides WHEN to probe and acts on what the
// probes conclude. Probes run on this goroutine, one at a time.
//
// When (all event-driven but the last):
//   - LinkUp, after linkUpGrace;
//   - an in-band trigger: sing-box timed out on a destination routed through
//     this client (NoteEgressFailure), at most once per triggerDebounce;
//   - confirmDelay after a probe that saw the data plane dead;
//   - the background tick (checkInterval) while Up, so the card stays honest
//     while nothing uses the tunnel.
//
// Acting: a dead verdict seen by two consecutive probes asks for a reconnect
// (tryRecover, rate-limited); anything else resets the streak.
func (g *Guard) watchOne(ctx context.Context, bus *events.Bus, c TunnelClient, trigger <-chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()

	states := watchAdapterUpFn(ctx, c.Adapter, adapterPollInterval)

	var probeTimer *time.Timer
	var probeC <-chan time.Time
	schedule := func(d time.Duration) {
		if probeTimer != nil {
			probeTimer.Stop()
		}
		probeTimer = time.NewTimer(d)
		probeC = probeTimer.C
	}
	cancelTimer := func() {
		if probeTimer != nil {
			probeTimer.Stop()
			probeTimer = nil
		}
		probeC = nil
	}
	defer cancelTimer()

	var tickC <-chan time.Time
	if g.checkInterval > 0 {
		t := time.NewTicker(g.checkInterval)
		defer t.Stop()
		tickC = t.C
	}

	up := false
	firstSeen := false
	deadStreak := 0
	var lastProbe time.Time

	run := func(why string) {
		lastProbe = g.nowFn()
		r := g.probeOnce(ctx, bus, c)
		if r.noClaim {
			return
		}
		if r.verdict != events.TunnelDataDead {
			deadStreak = 0
			return
		}
		deadStreak++
		if deadStreak == 1 {
			g.log(LevelInfo, fmt.Sprintf("%s [watcher]: client=%s data plane looks dead (%s probe) — confirming in %s", logPrefix, c.Name, why, confirmDelay))
			schedule(confirmDelay)
			return
		}
		if g.tryRecover(bus, c, r) {
			deadStreak = 0 // the reconnect's own LinkUp probe starts over
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case state, ok := <-states:
			if !ok {
				return
			}
			if !firstSeen {
				// WatchAdapterUp publishes the initial state synchronously; the
				// startup probe already covered it. Carry its verdict on: a
				// dead startup verdict still needs its confirmation.
				firstSeen = true
				up = state == process.LinkUp
				if up && g.lastVerdict(c.Name) == events.TunnelDataDead {
					deadStreak = 1
					schedule(confirmDelay)
				}
				continue
			}
			switch state {
			case process.LinkUp:
				up = true
				deadStreak = 0
				g.log(LevelInfo, fmt.Sprintf("%s [watcher]: client=%s adapter=%q LinkUp — probing in %s", logPrefix, c.Name, c.Adapter, linkUpGrace))
				schedule(linkUpGrace)
			case process.LinkDown:
				up = false
				deadStreak = 0
				g.log(LevelInfo, fmt.Sprintf("%s [watcher]: client=%s adapter=%q LinkDown — cancelling pending probe, clearing alert", logPrefix, c.Name, c.Adapter))
				cancelTimer()
				g.clearAlert(bus, c)
				g.resetAlertState(c.Name)
				g.publish(c, dataResult{noClaim: true})
			}
		case <-probeC:
			cancelTimer()
			if up {
				run("scheduled")
			}
		case <-trigger:
			if !up || probeC != nil || g.nowFn().Sub(lastProbe) < triggerDebounce {
				continue // a probe is due anyway, or one just ran
			}
			run("traffic-triggered")
		case <-tickC:
			if !up || probeC != nil || g.nowFn().Sub(lastProbe) < g.checkInterval/2 {
				continue
			}
			run("periodic")
		}
	}
}

// lastVerdict is the client's last published data-plane verdict.
func (g *Guard) lastVerdict(client string) string {
	st := g.state(client)
	g.recMu.Lock()
	defer g.recMu.Unlock()
	return st.verdict
}
