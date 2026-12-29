package tunnelhealth

import (
	"context"
	"fmt"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/i18n"
)

const (
	// alertField is the prefix for the RuntimeAlert.Field key. The full
	// key is "tunnel-health:<client>" — that keeps the UI's upsert/clear
	// keyed per-client and lets the user see one alert per affected
	// tunnel rather than a global "tunnel-health" smear.
	alertField = "tunnel-health"

	// alertRepeatInterval suppresses log/alert spam: if a client has been
	// continuously zombie since lastAlertAt, we re-emit the alert at this
	// cadence so the user still sees a refreshed timestamp in the UI.
	// Below this interval the probe-loop is silent (no log line, no event)
	// for the SAME client.
	alertRepeatInterval = 5 * time.Minute
)

// probeOnce is the single decision point: query adapter status + DNS, run the
// data-plane signals (dataplane.go) and turn the verdict into log lines, the
// attention alert and the snapshot the TUI shows on the client's card.
//
// It never acts on the machine itself. The one action this package can take —
// asking the client's activator for a reconnect — is the watcher's, and only
// after a dead verdict held over two probes (watcher.go, tryRecover).
func (g *Guard) probeOnce(ctx context.Context, bus *events.Bus, c TunnelClient) dataResult {
	if ctx.Err() != nil {
		return dataResult{noClaim: true}
	}
	if g.offlineFn != nil && g.offlineFn() {
		g.log(LevelInfo, fmt.Sprintf("%s: client=%s probe skipped — no internet uplink", logPrefix, c.Name))
		return dataResult{noClaim: true, linkUp: true}
	}
	status, idx, err := g.queryAdapter(ctx, c.Adapter)
	if err != nil {
		g.log(LevelInfo, fmt.Sprintf("%s: client=%s adapter=%q not visible, skip (%v)", logPrefix, c.Name, c.Adapter, err))
		return dataResult{noClaim: true}
	}
	if !strings.EqualFold(status, "Up") {
		// Adapter is down — not zombie, just disconnected. Clear any
		// stale alert and bail; the watcher will re-probe on next
		// LinkUp transition.
		g.clearAlert(bus, c)
		g.resetAlertState(c.Name)
		g.log(LevelInfo, fmt.Sprintf("%s: client=%s adapter=%q Status=%s — nothing to verify", logPrefix, c.Name, c.Adapter, status))
		r := dataResult{noClaim: true}
		g.publish(c, r)
		return r
	}
	dns, err := g.queryDNS(ctx, idx)
	if err != nil {
		g.log(LevelWarn, fmt.Sprintf("%s: client=%s read DNS failed: %v", logPrefix, c.Name, err))
		return dataResult{noClaim: true, linkUp: true}
	}
	r := g.measure(ctx, c, idx, dns)
	switch r.verdict {
	case events.TunnelDataOK:
		// Only log on STATE TRANSITION (zombie -> healthy or first
		// healthy report). Otherwise quiet to avoid log spam.
		if g.transitionToHealthy(c.Name) {
			if r.dns.state == sigOK {
				g.log(LevelInfo, fmt.Sprintf("%s: client=%s adapter=%q Up, DNS reachable — healthy", logPrefix, c.Name, c.Adapter))
			} else {
				g.log(LevelInfo, fmt.Sprintf("%s: client=%s adapter=%q Up, data plane answers (%s) — healthy", logPrefix, c.Name, c.Adapter, r.signals()))
			}
			g.clearAlert(bus, c)
		}
		g.noteRecovered(c)

	case events.TunnelDataDead:
		if g.transitionToZombie(c.Name) {
			g.log(LevelWarn, fmt.Sprintf("%s: client=%s adapter=%q Up but data plane DEAD (%s) — %s",
				logPrefix, c.Name, c.Adapter, r.signals(), g.deadAction(c)))
			g.emitZombieAlertMsg(bus, c,
				fmt.Sprintf("tunnel %q is Up but nothing crosses it (%s)", c.Name, r.signals()),
				g.deadSuggestion(c))
		}

	case events.TunnelDataSuspect:
		// One silent signal is not a diagnosis (B16) — the pre-2026-11-02
		// alert, no action.
		if g.transitionToZombie(c.Name) {
			if r.dns.state == sigFail {
				g.log(LevelWarn, fmt.Sprintf("%s: client=%s adapter=%q Up but DNS unreachable [%s] — manual reconnect suggested", logPrefix, c.Name, c.Adapter, strings.Join(dns, ",")))
				g.emitZombieAlert(bus, c)
			} else {
				g.log(LevelWarn, fmt.Sprintf("%s: client=%s adapter=%q Up but %s — manual reconnect suggested", logPrefix, c.Name, c.Adapter, r.signals()))
				g.emitZombieAlertMsg(bus, c, fmt.Sprintf(i18n.Text(
					"Туннель %q активен, одна проверка осталась без ответа (%s)",
					"Tunnel %q is Up but one probe received no reply (%s)"), c.Name, r.signals()),
					manualHintForKind(c.Kind))
			}
		}

	default:
		// No signal could support a verdict — no private DNS and no gateway
		// to ask, or the DNS channel is hijacked (B112). Claiming health here
		// is what made this guard look permanently green; clearing a standing
		// alert on a verdict we cannot support would be worse. Leave the alert
		// state exactly as it was.
		if len(dns) == 0 {
			g.log(LevelInfo, fmt.Sprintf("%s: client=%s adapter=%q Up but no DNS configured — skip (no probe target)", logPrefix, c.Name, c.Adapter))
		}
	}
	g.publish(c, r)
	return r
}

// deadAction names what happens next to a dead data plane, for the log line.
func (g *Guard) deadAction(c TunnelClient) string {
	if g.recoverMode == recoverReconnect && g.recoverFn != nil && c.CanReconnect {
		return "automatic reconnect once a second probe confirms"
	}
	return "manual reconnect suggested"
}

// deadSuggestion is the alert's call to action.
func (g *Guard) deadSuggestion(c TunnelClient) string {
	manual := manualHintForKind(c.Kind)
	switch {
	case g.recoverMode == recoverReconnect && g.recoverFn != nil && c.CanReconnect:
		return "the pilot reconnects it automatically (at most 3 times an hour); if it stays dead: " + manual
	case c.CanReconnect:
		return "reconnect it with [n] on its card, or " + manual
	}
	return manual
}

// transitionToHealthy returns true iff the previous probe verdict for
// this client was NOT healthy (i.e. zombie or never seen). The caller
// uses this to log/emit only on edge — successive healthy probes are
// silent.
func (g *Guard) transitionToHealthy(client string) bool {
	g.recMu.Lock()
	defer g.recMu.Unlock()
	st, ok := g.recoveries[client]
	if !ok {
		st = &recoveryState{}
		g.recoveries[client] = st
	}
	wasZombie := st.lastVerdictZombie
	st.lastVerdictZombie = false
	// First-ever probe (lastAt zero) counts as a transition so startup
	// logs one healthy line per client.
	return wasZombie || st.lastAt.IsZero()
}

// transitionToZombie returns true iff the alert should be emitted now.
// True on the first zombie report for this client and again every
// alertRepeatInterval while it remains zombie. Avoids the runtime log
// being flooded by repeated probe results for an unchanging condition.
func (g *Guard) transitionToZombie(client string) bool {
	now := g.nowFn()
	g.recMu.Lock()
	defer g.recMu.Unlock()
	st, ok := g.recoveries[client]
	if !ok {
		st = &recoveryState{}
		g.recoveries[client] = st
	}
	wasZombie := st.lastVerdictZombie
	st.lastVerdictZombie = true
	if !wasZombie || st.lastAt.IsZero() || now.Sub(st.lastAt) >= alertRepeatInterval {
		st.lastAt = now
		return true
	}
	return false
}

// resetAlertState forgets the cached verdict for a client. Called when
// the adapter goes down: any LinkUp transition starts a fresh probe
// state, so the next healthy verdict still logs one line.
func (g *Guard) resetAlertState(client string) {
	g.recMu.Lock()
	defer g.recMu.Unlock()
	if st, ok := g.recoveries[client]; ok {
		st.lastVerdictZombie = false
		st.lastAt = time.Time{}
	}
}

// emitZombieAlert publishes the Warn-level RuntimeAlert that drives the
// UI attention queue and call-to-action area. Level=Warn (not Error)
// because the tunnel may simply be in a transient state right after a
// reconnect — the alert is informational, not critical.
//
// The suggestion is per-kind (OpenVPN GUI Disconnect/Connect, Cisco
// Disconnect/Reconnect+TOTP) so the user gets a concrete action.
func (g *Guard) emitZombieAlert(bus *events.Bus, c TunnelClient) {
	g.emitZombieAlertMsg(bus, c,
		fmt.Sprintf("tunnel %q is Up but its DNS is unreachable — likely zombie state", c.Name),
		manualHintForKind(c.Kind))
}

func (g *Guard) emitZombieAlertMsg(bus *events.Bus, c TunnelClient, msg, suggestion string) {
	if bus == nil {
		return
	}
	bus.Publish(events.Event{
		Kind: events.RuntimeAlert,
		At:   g.nowFn(),
		RuntimeAlert: events.ConfigFinding{
			Level:      events.SevWarn,
			Field:      fmt.Sprintf("%s:%s", alertField, c.Name),
			Message:    msg,
			Suggestion: suggestion,
			Client:     c.Name,
		},
	})
}

// clearAlert pushes a SevInfo RuntimeAlert with the same Field as the
// zombie alert. The UI's upsert/clear convention treats SevInfo (0) as
// "the action for this Field+Client is resolved" and removes it from
// the attention queue.
func (g *Guard) clearAlert(bus *events.Bus, c TunnelClient) {
	if bus == nil {
		return
	}
	bus.Publish(events.Event{
		Kind: events.RuntimeAlert,
		At:   g.nowFn(),
		RuntimeAlert: events.ConfigFinding{
			Level:   events.SevInfo,
			Field:   fmt.Sprintf("%s:%s", alertField, c.Name),
			Message: fmt.Sprintf("tunnel %q is healthy", c.Name),
			Client:  c.Name,
		},
	})
}

// manualHintForKind picks the user-action string for the zombie alert.
// Kept here (rather than inline) so it can grow per-kind without
// cluttering the probe logic.
func manualHintForKind(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case config.KindOpenVPN:
		return "in OpenVPN GUI: right-click → Disconnect → Connect again"
	case config.KindCisco:
		return "in Cisco Secure Client: Disconnect, then reconnect (re-enter TOTP if prompted)"
	}
	return "disconnect and reconnect the VPN client manually"
}
