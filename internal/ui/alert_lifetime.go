package ui

import (
	"strings"
	"time"

	"singbox-watchdog/internal/events"
)

// How long a runtime alert stays. The source that raised it withdraws it, and it
// raises it once, on the transition — so an alert the TUI drops on its own is
// gone for good, however long its cause lasts. The TUI may therefore drop only
// what no source will withdraw:
//
//   - alerts tied to one sing-box process, when the next one starts;
//   - alerts about a client's start, when the client runs;
//   - alerts about a client that left the profile.

// alertEndsWithSingBox marks the first kind: found in the log of one process
// (the filter that would withdraw it ends with that process), or a one-time
// notice about a restart or a proposal.
func alertEndsWithSingBox(f events.ConfigFinding) bool {
	field := strings.ToLower(strings.TrimSpace(f.Field))
	return strings.HasPrefix(field, "runtime.singbox.") ||
		strings.HasSuffix(field, ".proxy_transport") ||
		underlayAlertIsUpstreamRejects(f) ||
		field == "routes.arbitration" ||
		field == "runtime.access_groups.proposal"
}

// alertEndsWithClientStart marks the second kind.
func alertEndsWithClientStart(f events.ConfigFinding) bool {
	field := strings.ToLower(f.Field)
	return strings.Contains(field, "proxy_down") ||
		strings.Contains(field, "proxy_transport") ||
		strings.Contains(field, "needs_user")
}

func (m *model) dropRuntimeAlerts(drop func(events.ConfigFinding) bool) {
	kept := make([]events.ConfigFinding, 0, len(m.runtimeAlerts))
	for _, alert := range m.runtimeAlerts {
		if !drop(alert) {
			kept = append(kept, alert)
		}
	}
	m.runtimeAlerts = kept
}

// alertSettled reports that the model already applied a newer start which ends
// e's alert. The board delivers such an alert late when only its own copy was
// dropped from bus.Events.
func (m model) alertSettled(e events.Event) bool {
	if e.Seq == 0 {
		return false
	}
	newerState := func(client string) bool {
		key, _ := events.StateKey(events.Event{Kind: events.Running, Client: client})
		return m.stateSeq[key] > e.Seq
	}
	f := e.RuntimeAlert
	if alertEndsWithSingBox(f) && newerState("") {
		switch m.state {
		case events.Starting, events.Restarting, events.Running:
			return true
		}
	}
	return f.Client != "" && alertEndsWithClientStart(f) && newerState(f.Client) &&
		m.clientState[f.Client].kind == events.Running
}

// failurePanelWindow is the "in the last 10m" of the two failure panels. Their
// snapshots arrive with new failures only, so old rows have to age here.
const failurePanelWindow = 10 * time.Minute

func (m *model) expireFailurePanels(now time.Time) {
	cut := now.Add(-failurePanelWindow)
	var egress []events.EgressFailureStat
	for _, s := range m.egressFailures {
		if !s.Last.Before(cut) {
			egress = append(egress, s)
		}
	}
	m.egressFailures = egress
	var handshakes []events.ProxyHandshakeStat
	for _, s := range m.handshakeMismatches {
		if !s.Last.Before(cut) {
			handshakes = append(handshakes, s)
		}
	}
	m.handshakeMismatches = handshakes
}
