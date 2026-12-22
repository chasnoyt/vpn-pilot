package orchestrator

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/process"
)

var alarmT0 = time.Date(2026, 10, 4, 10, 0, 0, 0, time.UTC)

func noteFailures(a *egressAlarm, at time.Time, cause, via string, dns bool, hosts ...string) {
	for _, h := range hosts {
		a.note(process.EgressFailure{Host: h, Cause: cause, Via: via, DNSName: dns, At: at})
	}
}

func TestEgressAlarm_RaisesOnFailuresAcrossHostsAndLogsTheEdge(t *testing.T) {
	a := &egressAlarm{}
	noteFailures(a, alarmT0, "timeout", "", false, "198.51.100.1:443", "198.51.100.2:443", "198.51.100.3:443", "198.51.100.1:443", "198.51.100.2:443")

	f, send, logIt := a.evaluate(alarmT0.Add(time.Second), false)
	if !send || !logIt || f.Level != events.SevWarn || f.Field != egressAlarmField {
		t.Fatalf("raise: send=%v log=%v finding=%+v", send, logIt, f)
	}
	for _, want := range []string{"Outbound connections failing", "3 hosts", "timeouts", "198.51.100.1:443"} {
		if !strings.Contains(f.Message, want) {
			t.Errorf("message %q lacks %q", f.Message, want)
		}
	}
	if !strings.Contains(f.Suggestion, "[t]") || !strings.Contains(f.Suggestion, "switch profile") {
		t.Errorf("suggestion %q: want the trace hotkey and the profile switch", f.Suggestion)
	}

	// Active, nothing new to say before the refresh interval.
	if _, send, _ := a.evaluate(alarmT0.Add(2*time.Second), false); send {
		t.Error("an active alarm re-sent before egressAlarmRefresh")
	}
}

// One dead website keeps timing out: that is the destination, not the egress.
func TestEgressAlarm_OneHostNeverRaises(t *testing.T) {
	a := &egressAlarm{}
	for i := 0; i < 20; i++ {
		noteFailures(a, alarmT0.Add(time.Duration(i)*time.Second), "timeout", "", false, "198.51.100.7:443")
	}
	if _, send, _ := a.evaluate(alarmT0.Add(21*time.Second), false); send {
		t.Error("20 failures to a single host raised the egress alarm")
	}
}

// Causes another surface already names are not the alarm's: a closed port is
// the destination; a client that is down or connecting has its own row/alert.
func TestEgressAlarm_IgnoresRefusedAndClientUnderlayDown(t *testing.T) {
	a := &egressAlarm{}
	noteFailures(a, alarmT0, "refused", "", false, "198.51.100.1:443", "198.51.100.2:443", "198.51.100.3:443", "198.51.100.4:443", "198.51.100.5:443")
	noteFailures(a, alarmT0, "underlay-down", "corp-ac", true, "a.corp.example", "b.corp.example", "c.corp.example", "d.corp.example", "e.corp.example")
	if _, send, _ := a.evaluate(alarmT0.Add(time.Second), false); send {
		t.Error("refused / client underlay-down failures raised the egress alarm")
	}

	// A loopback port no client owns is named by nobody else: it counts.
	noteFailures(a, alarmT0, "underlay-down", ":3067", true, "a.example", "b.example", "c.example", "d.example", "e.example")
	f, send, _ := a.evaluate(alarmT0.Add(time.Second), false)
	if !send || !strings.Contains(f.Suggestion, "port 3067") {
		t.Errorf("unowned proxy port: send=%v suggestion=%q, want a raise naming port 3067", send, f.Suggestion)
	}
}

func TestEgressAlarm_ClearsOnceTheWindowGoesQuiet(t *testing.T) {
	a := &egressAlarm{}
	noteFailures(a, alarmT0, "timeout", "", false, "198.51.100.1:443", "198.51.100.2:443", "198.51.100.3:443", "198.51.100.4:443", "198.51.100.5:443")
	if _, send, _ := a.evaluate(alarmT0.Add(time.Second), false); !send {
		t.Fatal("no raise")
	}
	// One straggler inside the window keeps it under the quiet bar.
	noteFailures(a, alarmT0.Add(50*time.Second), "timeout", "", false, "198.51.100.9:443")
	f, send, logIt := a.evaluate(alarmT0.Add(egressAlarmWindow+5*time.Second), false)
	if !send || !logIt || f.Level != events.SevInfo || f.Field != egressAlarmField || f.Client != "" {
		t.Fatalf("clear: send=%v log=%v finding=%+v; want an Info clear on the same Field, no Client", send, logIt, f)
	}
	if _, send, _ := a.evaluate(alarmT0.Add(egressAlarmWindow+10*time.Second), false); send {
		t.Error("a cleared alarm sent again with nothing new")
	}
}

// Every failure while the uplink is gone is that outage; its own chip names it.
func TestEgressAlarm_HoldsOffAndHandsOverWhileOffline(t *testing.T) {
	a := &egressAlarm{}
	noteFailures(a, alarmT0, "timeout", "", false, "198.51.100.1:443", "198.51.100.2:443", "198.51.100.3:443", "198.51.100.4:443", "198.51.100.5:443")
	if _, send, _ := a.evaluate(alarmT0.Add(time.Second), true); send {
		t.Fatal("raised while offline")
	}
	if _, send, _ := a.evaluate(alarmT0.Add(2*time.Second), false); !send {
		t.Fatal("no raise once back online with the failures still in the window")
	}
	f, send, _ := a.evaluate(alarmT0.Add(3*time.Second), true)
	if !send || f.Level != events.SevInfo {
		t.Errorf("going offline with an active alarm: send=%v finding=%+v; want a clear", send, f)
	}
}

// A refresh re-sends with fresh numbers (it also restores the chip after the
// TUI drops runtime alerts on a sing-box start) but does not log again.
func TestEgressAlarm_RefreshesWithoutLogging(t *testing.T) {
	a := &egressAlarm{}
	noteFailures(a, alarmT0, "timeout", "", false, "198.51.100.1:443", "198.51.100.2:443", "198.51.100.3:443", "198.51.100.4:443", "198.51.100.5:443")
	a.evaluate(alarmT0.Add(time.Second), false)
	noteFailures(a, alarmT0.Add(30*time.Second), "timeout", "", false, "198.51.100.6:443", "198.51.100.7:443")
	f, send, logIt := a.evaluate(alarmT0.Add(time.Second+egressAlarmRefresh), false)
	if !send || logIt || f.Level != events.SevWarn || !strings.Contains(f.Message, "7 hosts") {
		t.Errorf("refresh: send=%v log=%v message=%q; want an unlogged re-send counting 7 hosts", send, logIt, f.Message)
	}
}

func TestEgressAlarm_WordsDNSAndASingleClientPath(t *testing.T) {
	dns := egressAlarmFinding([]process.EgressFailure{
		{Host: "a.example", Cause: "timeout", DNSName: true},
		{Host: "b.example", Cause: "timeout", DNSName: true},
	})
	if !strings.HasPrefix(dns.Message, "DNS lookups failing: 2 names") || !strings.Contains(dns.Suggestion, "dns.servers[].via") {
		t.Errorf("DNS-only: %q / %q", dns.Message, dns.Suggestion)
	}

	// The client reports Up (underlay-down would not have reached the alarm),
	// yet everything routed through it times out.
	via := egressAlarmFinding([]process.EgressFailure{
		{Host: "jira.corp.example", Cause: "timeout", Via: "corp-ovpn", DNSName: true},
		{Host: "198.51.100.5:443", Cause: "timeout", Via: "corp-ovpn"},
	})
	if !strings.Contains(via.Message, "all routed via corp-ovpn") || !strings.HasPrefix(via.Suggestion, "check corp-ovpn") {
		t.Errorf("single client path: %q / %q", via.Message, via.Suggestion)
	}
}

func TestEgressAlarm_NilSafe(t *testing.T) {
	var a *egressAlarm
	a.note(process.EgressFailure{Host: "x", Cause: "timeout", At: alarmT0})
	if _, send, _ := a.evaluate(alarmT0, false); send {
		t.Error("nil alarm sent")
	}
}
