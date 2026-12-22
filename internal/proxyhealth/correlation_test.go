package proxyhealth

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

// testCorrelationGuard builds a Guard with a controllable clock plus a
// snapshot sink, so the escalation path (resource ceiling + upstream
// rejections) can be driven deterministically.
func testCorrelationGuard(sampler Sampler, resolver PortResolver) (*Guard, *[]events.ConfigFinding, *[][]events.UnderlayResourceStat, func(time.Time)) {
	var findings []events.ConfigFinding
	var snapshots [][]events.UnderlayResourceStat
	clock := time.Unix(1_000_000, 0)
	g := &Guard{
		log:         func(string, string) {},
		sampler:     sampler,
		resolver:    resolver,
		alert:       func(f events.ConfigFinding) { findings = append(findings, f) },
		snapshot:    func(s []events.UnderlayResourceStat) { snapshots = append(snapshots, s) },
		thr:         DefaultThresholds,
		nowFn:       func() time.Time { return clock },
		tracks:      map[string]*track{},
		lastAlertAt: map[string]time.Time{},
		activeLevel: map[string]events.Severity{},
	}
	return g, &findings, &snapshots, func(t time.Time) { clock = t }
}

// A leaking core alone is a WARN; the same core refusing upstream connections
// is the user's traffic already breaking, so it escalates to SevError — and it
// does so immediately, without waiting out the WARN cooldown.
func TestCheck_RejectBurstEscalatesImmediately(t *testing.T) {
	g, got, _, setNow := testCorrelationGuard(
		fixedSample(Sample{PID: 35304, Handles: 30582, Threads: 2622}), alwaysPort(35304))
	base := time.Unix(1_000_000, 0)
	setNow(base)
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 1 || (*got)[0].Level != events.SevWarn {
		t.Fatalf("first pass = %+v, want one SevWarn", *got)
	}

	// sing-box starts reporting rejected socks5 requests attributed to karing.
	for i := 0; i < rejectBurst; i++ {
		g.NoteReject("karing", base.Add(time.Duration(i)*time.Second))
	}
	// Well inside the WARN cooldown: escalation must not be rate-limited.
	setNow(base.Add(time.Minute))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 2 {
		t.Fatalf("alerts = %d after reject burst, want 2 (escalation bypasses cooldown)", len(*got))
	}
	esc := (*got)[1]
	if esc.Level != events.SevError {
		t.Errorf("level = %v, want SevError", esc.Level)
	}
	if !strings.Contains(esc.Message, "rejected 10 upstream connections") {
		t.Errorf("message misses the rejection fact: %q", esc.Message)
	}
	if !strings.Contains(esc.Suggestion, "restart karing now") {
		t.Errorf("suggestion = %q, want the restart-now CTA", esc.Suggestion)
	}
	if esc.Field != LeakField("karing") {
		t.Errorf("field = %q, want the same field as the WARN (upsert, not a second chip)", esc.Field)
	}
}

// Rejections below the burst threshold are noise (clients open and close
// upstream requests all the time) and must not escalate the finding.
func TestCheck_FewRejectsDoNotEscalate(t *testing.T) {
	g, got, _, setNow := testCorrelationGuard(
		fixedSample(Sample{PID: 1, Handles: 30000, Threads: 2000}), alwaysPort(1))
	base := time.Unix(1_000_000, 0)
	setNow(base)
	g.check(Client{Name: "karing", Port: 3067})
	for i := 0; i < rejectBurst-1; i++ {
		g.NoteReject("karing", base.Add(time.Duration(i)*time.Second))
	}
	setNow(base.Add(time.Minute))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 1 {
		t.Fatalf("alerts = %d, want 1 (no escalation below the burst threshold)", len(*got))
	}
}

// Rejections age out of the window: a burst an hour ago says nothing about now.
func TestNoteReject_AgesOutOfWindow(t *testing.T) {
	g, got, _, setNow := testCorrelationGuard(
		fixedSample(Sample{PID: 1, Handles: 30000, Threads: 2000}), alwaysPort(1))
	base := time.Unix(1_000_000, 0)
	for i := 0; i < rejectBurst*2; i++ {
		g.NoteReject("karing", base.Add(time.Duration(i)*time.Second))
	}
	setNow(base.Add(rejectWindow + time.Minute))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 1 || (*got)[0].Level != events.SevError && (*got)[0].Level != events.SevWarn {
		t.Fatalf("alerts = %+v", *got)
	}
	if (*got)[0].Level != events.SevWarn {
		t.Fatalf("level = %v, want SevWarn (stale rejections must not escalate)", (*got)[0].Level)
	}
}

// The growth rate is the leak story: a level says "big", a slope says "leaking".
func TestCheck_MessageCarriesGrowthRate(t *testing.T) {
	threads := uint32(1600)
	sampler := func(uint32) (Sample, bool) {
		return Sample{PID: 1, Handles: 9000, Threads: threads}, true
	}
	g, got, _, setNow := testCorrelationGuard(sampler, alwaysPort(1))
	base := time.Unix(1_000_000, 0)
	setNow(base)
	g.check(Client{Name: "karing", Port: 3067})

	// One hour later, +120 threads.
	threads = 1720
	setNow(base.Add(time.Hour))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 2 {
		t.Fatalf("alerts = %d, want 2 (cooldown elapsed)", len(*got))
	}
	msg := (*got)[1].Message
	if !strings.Contains(msg, "+120 threads/h") {
		t.Errorf("message misses the growth rate: %q", msg)
	}
	if !strings.Contains(msg, "observed over 1h") {
		t.Errorf("message misses the observation span: %q", msg)
	}
}

// Restarting the underlay is the action pilot asks for; when the user takes it,
// the finding must clear instead of hanging around against a fresh process.
func TestCheck_ProcessRestartClearsFinding(t *testing.T) {
	sample := Sample{PID: 35304, Handles: 30582, Threads: 2622}
	sampler := func(uint32) (Sample, bool) { return sample, true }
	pid := uint32(35304)
	resolver := func(int) (uint32, bool) { return pid, true }
	g, got, _, setNow := testCorrelationGuard(sampler, resolver)
	base := time.Unix(1_000_000, 0)
	setNow(base)
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 1 {
		t.Fatalf("alerts = %d, want the initial WARN", len(*got))
	}

	// User restarts Karing: new PID, counters back to a healthy baseline.
	pid = 40112
	sample = Sample{PID: 40112, Handles: 900, Threads: 60}
	setNow(base.Add(2 * time.Minute))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 2 {
		t.Fatalf("alerts = %d, want a clear after the restart", len(*got))
	}
	clear := (*got)[1]
	if clear.Level != events.SevInfo {
		t.Errorf("level = %v, want SevInfo (upsert-clear)", clear.Level)
	}
	if clear.Field != LeakField("karing") {
		t.Errorf("clear field = %q, want the alert's field", clear.Field)
	}
	if !strings.Contains(clear.Message, "restarted") {
		t.Errorf("clear message = %q, want it to name the restart", clear.Message)
	}
}

// A core that drops back under the ceiling on its own also clears.
func TestCheck_BackUnderThresholdClears(t *testing.T) {
	sample := Sample{PID: 1, Handles: 30000, Threads: 2000}
	sampler := func(uint32) (Sample, bool) { return sample, true }
	g, got, _, setNow := testCorrelationGuard(sampler, alwaysPort(1))
	base := time.Unix(1_000_000, 0)
	setNow(base)
	g.check(Client{Name: "karing", Port: 3067})

	sample = Sample{PID: 1, Handles: 800, Threads: 40}
	setNow(base.Add(time.Minute))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 2 || (*got)[1].Level != events.SevInfo {
		t.Fatalf("alerts = %+v, want a clear once back under the ceiling", *got)
	}
	// And it stays quiet afterwards.
	setNow(base.Add(time.Hour))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 2 {
		t.Fatalf("alerts = %d, want no repeat once cleared", len(*got))
	}
}

// The snapshot is published for every watched underlay, healthy included —
// that is what makes the dashboard able to show a curve rather than only a
// threshold crossing.
func TestSweep_PublishesSnapshotForHealthyUnderlay(t *testing.T) {
	g, got, snaps, _ := testCorrelationGuard(
		fixedSample(Sample{PID: 4242, Handles: 700, Threads: 34}), alwaysPort(4242))
	g.sweep([]Client{{Name: "karing", Port: 3067}})
	if len(*got) != 0 {
		t.Fatalf("alerts = %d, want 0 for a healthy underlay", len(*got))
	}
	if len(*snaps) != 1 || len((*snaps)[0]) != 1 {
		t.Fatalf("snapshots = %+v, want one snapshot with one client", *snaps)
	}
	stat := (*snaps)[0][0]
	if stat.Client != "karing" || stat.Threads != 34 || stat.Handles != 700 || stat.PID != 4242 {
		t.Errorf("stat = %+v, want the raw counters", stat)
	}
	if stat.Over || stat.Degraded {
		t.Errorf("stat = %+v, want a healthy verdict", stat)
	}
}

// A client with no listener yields no stat at all (the proxy-port-down watcher
// owns that condition) and must not leave a stale leak finding behind.
func TestCheck_ListenerGoneClearsAndReportsNothing(t *testing.T) {
	sample := Sample{PID: 1, Handles: 30000, Threads: 2000}
	pid := uint32(1)
	up := true
	sampler := func(uint32) (Sample, bool) { return sample, true }
	resolver := func(int) (uint32, bool) {
		if !up {
			return 0, false
		}
		return pid, true
	}
	g, got, _, setNow := testCorrelationGuard(sampler, resolver)
	base := time.Unix(1_000_000, 0)
	setNow(base)
	g.check(Client{Name: "karing", Port: 3067})

	up = false
	setNow(base.Add(time.Minute))
	if _, ok := g.check(Client{Name: "karing", Port: 3067}); ok {
		t.Error("check reported a stat for a client with no listener")
	}
	if len(*got) != 2 || (*got)[1].Level != events.SevInfo {
		t.Fatalf("alerts = %+v, want the leak finding cleared when the listener goes away", *got)
	}
}
