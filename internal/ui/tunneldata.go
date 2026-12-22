package ui

import (
	"fmt"
	"strings"
	"time"

	"singbox-watchdog/internal/events"
)

// Tunnel data plane on the client card (2026-11-02).
//
// "run up" on a tunnel client's card used to be the adapter state and nothing
// else: a Cisco session sat green for 8 hours while not one packet crossed it.
// The card's third line now carries the layer above it — tunnel-health's
// verdict of whether traffic actually goes through (events.TunnelDataChecked):
//
//	data  ok            a reply came back through the tunnel
//	data  check         one probe silent, none answered (alert only)
//	data  DEAD          two independent probes silent
//	data  reconnecting  the pilot is dropping and rebuilding the session
//	data  —             not probed (adapter down, nothing to ask yet)

// applyTunnelData stores one client's verdict. Copy-on-write: the model is a
// value that bubbletea copies, the map must not be shared mutable state.
func (m *model) applyTunnelData(s events.TunnelDataStat) {
	name := strings.TrimSpace(s.Client)
	if name == "" {
		return
	}
	next := make(map[string]events.TunnelDataStat, len(m.tunnelData)+1)
	for k, v := range m.tunnelData {
		next[k] = v
	}
	next[name] = s
	m.tunnelData = next
}

func (m model) tunnelDataFor(client string) (events.TunnelDataStat, bool) {
	s, ok := m.tunnelData[strings.TrimSpace(client)]
	return s, ok
}

// tunnelDataCardValue renders the card's "data" value.
func tunnelDataCardValue(s events.TunnelDataStat, ok bool) string {
	if !ok {
		return dimStyle.Render("—")
	}
	switch s.Verdict {
	case events.TunnelDataOK:
		return stStyleOK.Render("ok")
	case events.TunnelDataSuspect:
		return stStyleWarn.Render("check")
	case events.TunnelDataDead:
		return lvlErrStyle.Render("DEAD")
	case events.TunnelDataRecovering:
		return stStyleWarn.Render("reconnecting")
	}
	return dimStyle.Render("—")
}

// tunnelDataInspectorValue is the inspector's "data" field: verdict, how long
// it holds, what each probe saw, the recovery state and the probe's age.
func tunnelDataInspectorValue(s events.TunnelDataStat, now time.Time) string {
	label := map[string]string{
		events.TunnelDataOK:         "ok",
		events.TunnelDataSuspect:    "check",
		events.TunnelDataDead:       "DEAD",
		events.TunnelDataRecovering: "reconnecting",
	}[s.Verdict]
	if label == "" {
		label = "not probed"
	}
	parts := []string{label}
	if !s.Since.IsZero() && s.Verdict != events.TunnelDataUnknown {
		parts[0] += " " + formatAge(s.Since, now)
	}
	if strings.TrimSpace(s.Signals) != "" {
		parts = append(parts, s.Signals)
	}
	if strings.TrimSpace(s.Recovery) != "" {
		parts = append(parts, s.Recovery)
	}
	if !s.At.IsZero() {
		parts = append(parts, fmt.Sprintf("checked %s ago", formatAge(s.At, now)))
	}
	return strings.Join(parts, " · ")
}

// tunnelHealthAlert matches tunnel-health's runtime alert
// (Field "tunnel-health:<client>"). Field-first: its copy says "tunnel",
// "DNS" and "Up", which the keyword branches would read as a proxy TUN or a
// DNS-settings problem.
func tunnelHealthAlert(alert events.ConfigFinding) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(alert.Field)), "tunnel-health:")
}
