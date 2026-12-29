package ui

import (
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

func alertMsg(field, client string) events.Event {
	return events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: events.ConfigFinding{
		Level: events.SevWarn, Field: field, Client: client, Message: "m", Suggestion: "s",
	}}
}

func hasAlert(m model, field string) bool {
	for _, a := range m.runtimeAlerts {
		if a.Field == field {
			return true
		}
	}
	return false
}

// Most alerts describe something that outlives sing-box and are raised once, on
// the transition: a rejected VPN login, a missing uplink, a hung child process.
// Restarting sing-box fixes none of them, and nobody raises them again, so a
// restart must not take them off the screen.
func TestRuntimeAlertsSurviveASingBoxRestart(t *testing.T) {
	keep := []events.Event{
		alertMsg("runtime.client.vpn.needs_user", "vpn"),
		alertMsg("runtime.host.process_abandoned", ""),
		alertMsg(events.FieldUplinkOffline, ""),
		alertMsg("runtime.egress.failing", ""),
		alertMsg("runtime.tun.tcp_plane", ""),
		alertMsg("tunnel-health:vpn", "vpn"),
		alertMsg("egress.ipv6_leak", ""),
		alertMsg("routes.default", "karing"),
		alertMsg("runtime.leak.sysproxy", ""),
	}
	// These come from the log of one sing-box process, or announce one restart;
	// nothing withdraws them when that process is gone.
	drop := []events.Event{
		alertMsg("runtime.singbox.dns_packet", ""),
		alertMsg("runtime.client.karing.proxy_transport", "karing"),
		alertMsg("underlay:karing:rejects", "karing"),
		alertMsg("routes.arbitration", ""),
	}
	for _, kind := range []events.Kind{events.Starting, events.Restarting, events.Running} {
		m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
		for _, e := range append(append([]events.Event{}, keep...), drop...) {
			m.applyEvent(e)
		}
		m.applyEvent(events.Event{Kind: kind, At: time.Now()})
		for _, e := range keep {
			if !hasAlert(m, e.RuntimeAlert.Field) {
				t.Errorf("sing-box %s removed %q although its cause is still there", kind, e.RuntimeAlert.Field)
			}
		}
		for _, e := range drop {
			if hasAlert(m, e.RuntimeAlert.Field) {
				t.Errorf("sing-box %s kept %q from the previous process", kind, e.RuntimeAlert.Field)
			}
		}
	}
}

// An alert about a client goes with the client: after a switch to a profile
// without it there is no card to act on, and its activator is stopped.
func TestRuntimeAlertsLeaveWithTheirClient(t *testing.T) {
	m := newModelWithProfiles(10, "corp", map[string][]ClientRow{
		"corp":   {{Name: "vpn"}, {Name: "karing"}},
		"travel": {{Name: "karing"}},
	}, make(chan events.Command, 4))
	m.applyEvent(alertMsg("runtime.client.vpn.needs_user", "vpn"))
	m.applyEvent(alertMsg("runtime.underlay.karing.resource_leak", "karing"))
	m.applyEvent(alertMsg("runtime.leak.door.3067.app.1", "elsewhere"))
	m.applyEvent(alertMsg("runtime.uplink", ""))
	m.applyEvent(events.Event{Kind: events.ProfileSwitched, Profile: "travel", At: time.Now()})

	if hasAlert(m, "runtime.client.vpn.needs_user") {
		t.Error("an alert of a client that left the profile is still shown")
	}
	for _, field := range []string{"runtime.underlay.karing.resource_leak", "runtime.leak.door.3067.app.1", "runtime.uplink"} {
		if !hasAlert(m, field) {
			t.Errorf("%q was removed although its client did not leave the profile", field)
		}
	}
}

// The board can deliver an alert after a newer event that already settled it,
// when only the alert's own copy was dropped from the queue.
func TestLateAlertDoesNotOutliveTheEventThatSettledIt(t *testing.T) {
	board, stamped := boardOf(t,
		alertMsg("runtime.client.vpn.needs_user", "vpn"),
		alertMsg("runtime.singbox.dns_packet", ""),
		alertMsg("runtime.uplink", ""),
		events.Event{Kind: events.Running, Client: "vpn", At: time.Now()},
		events.Event{Kind: events.Running, At: time.Now()},
	)
	m := newModelWithClients(10, "p", []ClientRow{{Name: "vpn"}}, make(chan events.Command, 4))
	for _, e := range stamped {
		if e.Kind == events.Running {
			m, _ = m.applyEventMsg(e)
		}
	}
	m, _ = m.applyStateBoard(board)
	if hasAlert(m, "runtime.client.vpn.needs_user") || hasAlert(m, "runtime.singbox.dns_packet") {
		t.Errorf("a late alert came back after the start that settled it: %+v", m.runtimeAlerts)
	}
	if !hasAlert(m, "runtime.uplink") {
		t.Error("an alert no start settles was lost")
	}
}

// A refused reload answers with ConfigApplied only: the running stack never
// changed. The TUI put up the loading screen when it sent the request and must
// take it down again.
func TestRejectedReloadEndsTheLoadingScreen(t *testing.T) {
	m := modelWithWizardDeps(t, make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.Running, At: time.Now()})
	m.startupPhase = loaderPhaseStartup // set when the reload is requested
	m.applyEvent(events.Event{Kind: events.ConfigApplied, Config: m.cfg.Clone(), At: time.Now()})
	if m.isLoading() {
		t.Error("the loading screen stays up after a rejected reload while sing-box is running")
	}

	// While sing-box itself is still starting, the loader belongs to that start.
	m = modelWithWizardDeps(t, make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.Starting, At: time.Now()})
	m.applyEvent(events.Event{Kind: events.ConfigApplied, Config: m.cfg.Clone(), At: time.Now()})
	if !m.isLoading() {
		t.Error("the loading screen went away before sing-box started")
	}
}

// Both failure panels say "in the last 10m"; without new failures nothing sends
// a fresh snapshot, so the rows have to age here.
func TestFailurePanelsForgetOldRows(t *testing.T) {
	now := time.Now()
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.EgressFailureChecked, At: now, EgressFailures: []events.EgressFailureStat{
		{Host: "old.example.com", Count: 1, Last: now.Add(-11 * time.Minute)},
		{Host: "new.example.com", Count: 1, Last: now.Add(-time.Minute)},
	}})
	m.applyEvent(events.Event{Kind: events.ProxyHandshakeChecked, At: now, HandshakeMismatches: []events.ProxyHandshakeStat{
		{Peer: "127.0.0.1", Count: 1, Last: now.Add(-11 * time.Minute)},
	}})
	m, _ = updateModel(t, m, tickMsg(now))
	if len(m.egressFailures) != 1 || m.egressFailures[0].Host != "new.example.com" {
		t.Errorf("egress failures = %+v, want only the recent one", m.egressFailures)
	}
	if len(m.handshakeMismatches) != 0 {
		t.Errorf("handshake mismatches = %+v, want none", m.handshakeMismatches)
	}
}
