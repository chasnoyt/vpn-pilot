package orchestrator

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/process"
)

// egressAlarmField is the attention-queue identity of the finding. The UI
// matches it Field-first (ui/attention.go spells the literal out).
const egressAlarmField = "runtime.egress.failing"

// The alarm replaces two symptom surfaces fed by the same sing-box lines: the
// red "Egress: FAIL" Dashboard line (no raise/clear, no log, absent in
// --headless) and "runtime.singbox.dns" (raised by any single DNS failure,
// advised "edit dns.servers => direct", never cleared). It speaks only for
// failures no other surface already names:
//   - refused: the destination's port is closed — not the egress;
//   - underlay-down via a client: that client's row and its own alerts say it
//     (proxy port down, connecting, held fail-closed).
//
// Raise and clear are hysteretic over one sliding window: raise on
// egressAlarmMinNotes failures across egressAlarmMinHosts hosts, clear once the
// window holds at most egressAlarmQuietMax. One dead website never raises it;
// a dead exit fails every host within seconds.
var (
	egressAlarmWindow   = 60 * time.Second
	egressAlarmMinNotes = 5
	egressAlarmMinHosts = 3
	egressAlarmQuietMax = 1
	egressAlarmTick     = 5 * time.Second
	// egressAlarmRefresh re-sends an active alert with fresh numbers. It also
	// brings the chip back after the TUI dropped its runtime alerts (it does so
	// on every sing-box start) or the best-effort bus dropped the raise.
	egressAlarmRefresh = 30 * time.Second
	// egressAlarmMaxNotes bounds the window's memory in a storm; far past both
	// thresholds, so dropping the overflow changes no verdict.
	egressAlarmMaxNotes = 4096
)

type egressAlarm struct {
	mu     sync.Mutex
	notes  []process.EgressFailure
	active bool
	sentAt time.Time
}

// note takes one failure from the sing-box log pipeline (its goroutine).
func (a *egressAlarm) note(f process.EgressFailure) {
	if a == nil || !egressFailureAlarming(f) {
		return
	}
	a.mu.Lock()
	if len(a.notes) < egressAlarmMaxNotes {
		a.notes = append(a.notes, f)
	}
	a.mu.Unlock()
}

func egressFailureAlarming(f process.EgressFailure) bool {
	switch f.Cause {
	case "refused":
		return false
	case "underlay-down":
		// ":3067" is a port no configured client owns — nobody else names it.
		return f.Via == "" || strings.HasPrefix(f.Via, ":")
	}
	return true
}

// evaluate prunes the window and returns the finding to publish, if any: the
// raise, a refresh of an active alert, or the clear. logIt marks the two
// edges; refreshes go to the TUI only.
func (a *egressAlarm) evaluate(now time.Time, offline bool) (f events.ConfigFinding, send, logIt bool) {
	if a == nil {
		return events.ConfigFinding{}, false, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	cut := now.Add(-egressAlarmWindow)
	kept := a.notes[:0]
	for _, n := range a.notes {
		if n.At.After(cut) {
			kept = append(kept, n)
		}
	}
	a.notes = kept
	switch {
	case a.active && (offline || len(kept) <= egressAlarmQuietMax):
		a.active = false
		msg := "outbound connections recovered"
		if offline {
			// The uplink chip names this outage; two chips for one cause is noise.
			msg = "outbound failures handed over to the no-uplink alert"
		}
		return events.ConfigFinding{Level: events.SevInfo, Field: egressAlarmField, Message: msg}, true, true
	case !a.active && !offline && len(kept) >= egressAlarmMinNotes && egressDistinctHosts(kept) >= egressAlarmMinHosts:
		a.active, a.sentAt = true, now
		return egressAlarmFinding(kept), true, true
	case a.active && now.Sub(a.sentAt) >= egressAlarmRefresh:
		a.sentAt = now
		return egressAlarmFinding(kept), true, false
	}
	return events.ConfigFinding{}, false, false
}

func (o *Orchestrator) startEgressAlarm(ctx context.Context) {
	if o.egressAlarm == nil {
		return
	}
	go func() {
		t := time.NewTicker(egressAlarmTick)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-t.C:
				f, send, logIt := o.egressAlarm.evaluate(now, o.uplinkOffline())
				if !send {
					continue
				}
				o.emitRuntimeAlert(f)
				if logIt {
					logger.ForwardRuntimeAlert(o.log, o.bus, f)
				}
			}
		}
	}()
}

func egressDistinctHosts(notes []process.EgressFailure) int {
	seen := map[string]bool{}
	for _, n := range notes {
		seen[n.Host] = true
	}
	return len(seen)
}

// egressAlarmFinding words the window: what fails (INFO) and the one action
// that fits the dominant cause (CTA).
func egressAlarmFinding(notes []process.EgressFailure) events.ConfigFinding {
	hits := map[string]int{}
	causes := map[string]int{}
	via, sameVia := "", true
	dnsOnly := true
	for i, n := range notes {
		hits[n.Host]++
		causes[n.Cause]++
		if i == 0 {
			via = n.Via
		} else if n.Via != via {
			sameVia = false
		}
		dnsOnly = dnsOnly && n.DNSName
	}
	if !sameVia {
		via = ""
	}
	hosts := make([]string, 0, len(hits))
	for h := range hits {
		hosts = append(hosts, h)
	}
	sort.Slice(hosts, func(i, j int) bool {
		if hits[hosts[i]] != hits[hosts[j]] {
			return hits[hosts[i]] > hits[hosts[j]]
		}
		return hosts[i] < hosts[j]
	})
	if len(hosts) > 2 {
		hosts = hosts[:2]
	}
	cause := dominantCause(causes)

	subject, unit := "Outbound connections failing", "hosts"
	if dnsOnly {
		subject, unit = "DNS lookups failing", "names"
	}
	msg := fmt.Sprintf("%s: %d %s in the last %ds (%s), e.g. %s",
		subject, len(hits), unit, int(egressAlarmWindow.Seconds()), egressCauseWords(cause), strings.Join(hosts, ", "))
	if via != "" && !strings.HasPrefix(via, ":") {
		msg += " — all routed via " + via
	}
	return events.ConfigFinding{
		Level:      events.SevWarn,
		Field:      egressAlarmField,
		Message:    msg,
		Suggestion: egressAlarmAction(cause, via, dnsOnly),
	}
}

func dominantCause(causes map[string]int) string {
	best, n := "", -1
	for c, k := range causes {
		if k > n || (k == n && c < best) {
			best, n = c, k
		}
	}
	return best
}

func egressCauseWords(cause string) string {
	switch cause {
	case "timeout":
		return "timeouts"
	case "no-egress":
		return "tunnel adapter missing"
	case "underlay-down":
		return "proxy port refused"
	default:
		return "errors"
	}
}

func egressAlarmAction(cause, via string, dnsOnly bool) string {
	switch {
	case strings.HasPrefix(via, ":"):
		return "start the proxy client that listens on port " + strings.TrimPrefix(via, ":")
	case via != "":
		return "check " + via + ": it reports Up, but hosts routed through it fail — reconnect it or trace one host with [t]"
	case cause == "no-egress":
		return "reconnect the VPN client these hosts route through — its adapter is gone"
	case dnsOnly:
		return "check the DNS server these names resolve through (dns.servers[].via); trace one name with [t]"
	default:
		return "trace one host with [t]; if every host times out, the active exit is dead — switch profile"
	}
}
