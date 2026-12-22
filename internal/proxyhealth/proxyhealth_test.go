package proxyhealth

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

// testGuard builds a Guard with injected seams and returns a pointer to the
// slice that captures emitted findings. now is controllable via the returned
// setter so the cooldown can be exercised deterministically.
func testGuard(sampler Sampler, resolver PortResolver) (*Guard, *[]events.ConfigFinding, func(time.Time)) {
	var got []events.ConfigFinding
	clock := time.Unix(1_000_000, 0)
	g := &Guard{
		log:         func(string, string) {},
		sampler:     sampler,
		resolver:    resolver,
		alert:       func(f events.ConfigFinding) { got = append(got, f) },
		thr:         DefaultThresholds,
		nowFn:       func() time.Time { return clock },
		lastAlertAt: map[string]time.Time{},
	}
	set := func(t time.Time) { clock = t }
	return g, &got, set
}

func alwaysPort(pid uint32) PortResolver { return func(int) (uint32, bool) { return pid, true } }
func fixedSample(s Sample) Sampler       { return func(uint32) (Sample, bool) { return s, true } }

func TestCheck_OverThreadsAlerts(t *testing.T) {
	g, got, _ := testGuard(fixedSample(Sample{PID: 63540, Handles: 900, Threads: 2937}), alwaysPort(63540))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 1 {
		t.Fatalf("alerts = %d, want 1", len(*got))
	}
	f := (*got)[0]
	if f.Level != events.SevWarn {
		t.Errorf("level = %v, want SevWarn", f.Level)
	}
	if f.Client != "karing" || f.Field != "runtime.underlay.karing.resource_leak" {
		t.Errorf("field/client = %q/%q", f.Field, f.Client)
	}
	if !strings.Contains(f.Message, "2937 threads") || !strings.Contains(f.Suggestion, "restart karing") {
		t.Errorf("message=%q suggestion=%q", f.Message, f.Suggestion)
	}
}

func TestCheck_HandleOnlyLeakAlerts(t *testing.T) {
	g, got, _ := testGuard(fixedSample(Sample{PID: 1, Handles: 31386, Threads: 40}), alwaysPort(1))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 1 {
		t.Fatalf("alerts = %d, want 1 (handle-only leak)", len(*got))
	}
	if !strings.Contains((*got)[0].Message, "handle count over threshold") {
		t.Errorf("message = %q, want handle-only wording", (*got)[0].Message)
	}
}

func TestCheck_HealthyIsSilent(t *testing.T) {
	// A healthy sing-box baseline: 34 threads / 688 handles — far under threshold.
	g, got, _ := testGuard(fixedSample(Sample{PID: 1, Handles: 688, Threads: 34}), alwaysPort(1))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 0 {
		t.Fatalf("alerts = %d, want 0 for healthy underlay", len(*got))
	}
}

func TestCheck_NoListenerSilentAndNoSample(t *testing.T) {
	sampled := false
	sampler := func(uint32) (Sample, bool) { sampled = true; return Sample{}, true }
	resolver := func(int) (uint32, bool) { return 0, false } // client down
	g, got, _ := testGuard(sampler, resolver)
	g.check(Client{Name: "karing", Port: 3067})
	if sampled {
		t.Error("sampler called although no listener was found")
	}
	if len(*got) != 0 {
		t.Fatalf("alerts = %d, want 0 when client is down", len(*got))
	}
}

func TestCheck_UnreadableProcessSilent(t *testing.T) {
	sampler := func(uint32) (Sample, bool) { return Sample{}, false } // process gone/protected
	g, got, _ := testGuard(sampler, alwaysPort(1))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 0 {
		t.Fatalf("alerts = %d, want 0 for unreadable process", len(*got))
	}
}

func TestEmit_CooldownRateLimits(t *testing.T) {
	g, got, setNow := testGuard(fixedSample(Sample{PID: 1, Handles: 900, Threads: 2000}), alwaysPort(1))
	base := time.Unix(1_000_000, 0)
	setNow(base)
	g.check(Client{Name: "karing", Port: 3067})
	// Second check well within the cooldown window: suppressed.
	setNow(base.Add(alertCooldown - time.Second))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 1 {
		t.Fatalf("alerts = %d after in-cooldown recheck, want 1", len(*got))
	}
	// Past the cooldown: alerts again.
	setNow(base.Add(alertCooldown + time.Second))
	g.check(Client{Name: "karing", Port: 3067})
	if len(*got) != 2 {
		t.Fatalf("alerts = %d after cooldown elapsed, want 2", len(*got))
	}
}

func TestFilterWatchable_DropsAndDedups(t *testing.T) {
	in := []Client{
		{Name: "karing", Port: 3067},
		{Name: "karing-dup", Port: 3067}, // same underlay core -> deduped by port
		{Name: "no-port", Port: 0},       // dropped
		{Name: "v2rayn", Port: 10808},
	}
	out := filterWatchable(in)
	if len(out) != 2 {
		t.Fatalf("filtered = %d clients, want 2 (%+v)", len(out), out)
	}
	ports := map[int]bool{}
	for _, c := range out {
		ports[c.Port] = true
	}
	if !ports[3067] || !ports[10808] {
		t.Errorf("expected ports 3067+10808, got %+v", out)
	}
}

// noteFlaps records n flaps spaced a minute apart, ending at the guard's clock.
func noteFlaps(g *Guard, client string, n int, down time.Duration) {
	base := g.now().Add(-time.Duration(n) * time.Minute)
	for i := 0; i < n; i++ {
		g.NoteListenerFlap(client, base.Add(time.Duration(i)*time.Minute), down)
	}
}

// One flap is noise — the listener came back on its own and the recovery window
// absorbed it. Alerting on it would train the user to ignore the queue.
func TestFlaps_UnderThresholdIsSilent(t *testing.T) {
	g, got, _ := testGuard(fixedSample(Sample{PID: 1, Handles: 700, Threads: 40}), alwaysPort(1))
	c := Client{Name: "karing", Port: 3067}

	noteFlaps(g, c.Name, flapBurst-1, 4*time.Second)
	g.evaluateFlaps(c, g.now())

	if len(*got) != 0 {
		t.Fatalf("alerts = %d, want 0 below the burst threshold: %+v", len(*got), *got)
	}
}

func TestFlaps_BurstAlertsOnceAndRespectsCooldown(t *testing.T) {
	g, got, setNow := testGuard(fixedSample(Sample{PID: 1, Handles: 700, Threads: 40}), alwaysPort(1))
	c := Client{Name: "karing", Port: 3067}
	start := g.now()

	noteFlaps(g, c.Name, flapBurst, 12*time.Second)
	g.evaluateFlaps(c, g.now())

	if len(*got) != 1 {
		t.Fatalf("alerts = %d, want 1: %+v", len(*got), *got)
	}
	f := (*got)[0]
	if f.Level != events.SevWarn {
		t.Errorf("level = %v, want SevWarn", f.Level)
	}
	if f.Field != "runtime.underlay.karing.listener_flap" || f.Client != "karing" {
		t.Errorf("field/client = %q/%q", f.Field, f.Client)
	}
	// INFO slot carries the facts, CTA slot the action (ui-attention convention).
	if !strings.Contains(f.Message, "port 3067") || !strings.Contains(f.Message, "12s") {
		t.Errorf("message = %q, want the port and the longest gap", f.Message)
	}
	if !strings.Contains(f.Suggestion, "restart karing") {
		t.Errorf("suggestion = %q, want the restart CTA", f.Suggestion)
	}

	// Same level inside the cooldown: silent.
	setNow(start.Add(alertCooldown / 2))
	g.evaluateFlaps(c, g.now())
	if len(*got) != 1 {
		t.Fatalf("alerts = %d, want 1 inside the cooldown", len(*got))
	}

	// Past the cooldown, still flapping: one reminder.
	setNow(start.Add(alertCooldown + time.Minute))
	g.evaluateFlaps(c, g.now())
	if len(*got) != 2 {
		t.Fatalf("alerts = %d, want 2 after the cooldown", len(*got))
	}
}

// A finding that outlives its cause devalues the queue: once the window drains,
// the clear must be written immediately.
func TestFlaps_WindowDrainEmitsClear(t *testing.T) {
	g, got, setNow := testGuard(fixedSample(Sample{PID: 1, Handles: 700, Threads: 40}), alwaysPort(1))
	c := Client{Name: "karing", Port: 3067}
	start := g.now()

	noteFlaps(g, c.Name, flapBurst, 3*time.Second)
	g.evaluateFlaps(c, g.now())
	if len(*got) != 1 {
		t.Fatalf("setup: alerts = %d, want 1", len(*got))
	}

	setNow(start.Add(flapWindow + time.Hour))
	g.evaluateFlaps(c, g.now())

	if len(*got) != 2 {
		t.Fatalf("alerts = %d, want the clear to be emitted", len(*got))
	}
	clear := (*got)[1]
	if clear.Level != events.SevInfo || clear.Field != "runtime.underlay.karing.listener_flap" {
		t.Errorf("clear = level %v field %q, want SevInfo on the same field", clear.Level, clear.Field)
	}
}

// The user restarting the client is a new generation: the old flap history
// describes a process that no longer exists.
func TestFlaps_ClientRestartResetsHistory(t *testing.T) {
	pid := uint32(100)
	g, got, _ := testGuard(func(uint32) (Sample, bool) {
		return Sample{PID: pid, Handles: 700, Threads: 40}, true
	}, func(int) (uint32, bool) { return pid, true })
	c := Client{Name: "karing", Port: 3067}

	g.check(c) // establish the first process generation
	noteFlaps(g, c.Name, flapBurst, 5*time.Second)
	g.evaluateFlaps(c, g.now())
	if len(*got) != 1 {
		t.Fatalf("setup: alerts = %d, want 1", len(*got))
	}

	pid = 200 // user restarted Karing
	g.check(c)

	g.mu.Lock()
	remaining := len(g.tracks[c.Name].flaps)
	g.mu.Unlock()
	if remaining != 0 {
		t.Errorf("flap history = %d entries after restart, want 0", remaining)
	}
	if g.flapActive[c.Name] {
		t.Error("flap finding still active after the process was replaced")
	}
	var sawClear bool
	for _, f := range *got {
		if f.Field == "runtime.underlay.karing.listener_flap" && f.Level == events.SevInfo {
			sawClear = true
		}
	}
	if !sawClear {
		t.Error("no clear emitted for the flap finding after restart")
	}
}
