package nrptguard

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/regwatch"
)

// stubRegwatchSource is the test seam for the event-driven WatchRuntime
// path. `events` is the channel returned by Watch (test-owned —
// closed/written from the test goroutine); `err` and `fellBack` are
// returned verbatim from Watch.
//
// Two modes:
//
//  1. Setup failure: `err != nil` → WatchRuntime logs INFO and falls
//     through to pollLoop, exercising the legacy 30s-ticker branch.
//
//  2. Live event-driven path: `err == nil`; the test goroutine sends
//     struct{}{} on `events` to simulate a registry wake. The package's
//     Debounce wrapper trailing-edge-collapses bursts before they reach
//     the Acquire call in WatchRuntime's select loop.
type stubRegwatchSource struct {
	events   chan struct{}
	fellBack regwatch.FellBack
	err      error

	mu        sync.Mutex
	watchCount int
	lastSpec  regwatch.Spec
}

func (s *stubRegwatchSource) Watch(_ context.Context, spec regwatch.Spec) (<-chan struct{}, regwatch.FellBack, error) {
	s.mu.Lock()
	s.watchCount++
	s.lastSpec = spec
	s.mu.Unlock()
	if s.err != nil {
		return nil, s.fellBack, s.err
	}
	return s.events, s.fellBack, nil
}

func (s *stubRegwatchSource) snapshotSpec() regwatch.Spec {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSpec
}

// recordingLog accumulates log lines for assertions. Same shape used in
// dnscleanup_test / proxyguard_test — kept here to avoid cross-package
// test-helper coupling.
type recordingLog struct {
	mu    sync.Mutex
	lines []string
}

func (r *recordingLog) fn(level, msg string) {
	r.mu.Lock()
	r.lines = append(r.lines, level+":"+msg)
	r.mu.Unlock()
}

func (r *recordingLog) snapshot() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, len(r.lines))
	copy(out, r.lines)
	return out
}

// psStub is a programmable PS-shell-out replacement. respond receives
// the raw command string and returns the canned (stdout, err) pair.
// calls captures every shelled-out command in order so tests can assert
// on the sequence.
type psStub struct {
	mu      sync.Mutex
	calls   []string
	respond func(cmd string) (string, error)
}

func (s *psStub) fn(_ context.Context, cmd string) (string, error) {
	s.mu.Lock()
	s.calls = append(s.calls, cmd)
	s.mu.Unlock()
	if s.respond != nil {
		return s.respond(cmd)
	}
	return "", errors.New("psStub: no responder configured")
}

func (s *psStub) callCount(substr string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if strings.Contains(c, substr) {
			n++
		}
	}
	return n
}

func (s *psStub) callsSnapshot() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.calls))
	copy(out, s.calls)
	return out
}

// newTestGuard returns a Guard with a recording logger and a programmable
// PS stub already wired in.
func newTestGuard(t *testing.T, respond func(cmd string) (string, error)) (*Guard, *recordingLog, *psStub) {
	t.Helper()
	rl := &recordingLog{}
	stub := &psStub{respond: respond}
	g := New(rl.fn)
	g.runPSFn = stub.fn
	g.nativeListFn = nil // reads go through the stub
	return g, rl, stub
}

// ---- RulesForConfig projection ----------------------------------------

func TestRulesForConfig_NilOrEmpty(t *testing.T) {
	if got := RulesForConfig(nil); got != nil && len(got) != 0 {
		t.Errorf("nil cfg → got %v, want empty", got)
	}
	cfg := &config.Config{}
	if got := RulesForConfig(cfg); len(got) != 0 {
		t.Errorf("empty cfg → got %v, want empty", got)
	}
}

func TestRulesForConfig_DropsMalformed(t *testing.T) {
	cfg := &config.Config{
		NRPT: config.NRPT{Rules: []config.NRPTRule{
			{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53", "192.0.2.52"}},
			{Namespace: "", NameServers: []string{"1.2.3.4"}},         // empty NS → dropped
			{Namespace: ".bar.test", NameServers: nil},                // no servers → dropped
			{Namespace: "  .corp.test  ", NameServers: []string{" "}}, // whitespace-only server → dropped
			{Namespace: ".corp-x.example", NameServers: []string{"192.0.2.53"}},
		}},
	}
	got := RulesForConfig(cfg)
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2 (got %+v)", len(got), got)
	}
	// Sorted by namespace, so .corp-x.example < .corp-y.example.
	if got[0].Namespace != ".corp-x.example" || got[1].Namespace != ".corp-y.example" {
		t.Errorf("namespace order = %q,%q; want sorted (.corp-x.example, .corp-y.example)", got[0].Namespace, got[1].Namespace)
	}
}

// ---- parseNrptList / ruleKey ------------------------------------------

func TestParseNrptList_HandlesMixedOutput(t *testing.T) {
	out := "\n.corp-y.example|192.0.2.53,192.0.2.52\n" +
		"   .corp-x.example|10.0.0.5   \n" +
		"\n" +
		"malformed-no-pipe\n" +
		"|orphan-servers\n"
	got := parseNrptList(out)
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2 (got %+v)", len(got), got)
	}
	if got[0].Namespace != ".corp-y.example" || len(got[0].NameServers) != 2 {
		t.Errorf("row 0 = %+v", got[0])
	}
	if got[1].Namespace != ".corp-x.example" || len(got[1].NameServers) != 1 {
		t.Errorf("row 1 = %+v", got[1])
	}
}

// Order is the resolver's real fallback order (2026-06-19: a dead server
// ahead of a live one cost its timeout on every lookup), so a reordered
// list is drift the guard must correct, not an equivalent rule.
func TestSameServers_OrderSensitive(t *testing.T) {
	if !sameServers([]string{" 192.0.2.52", "192.0.2.53 "}, []string{"192.0.2.52", "192.0.2.53"}) {
		t.Error("whitespace-only differences must compare equal")
	}
	if sameServers([]string{"192.0.2.53", "192.0.2.52"}, []string{"192.0.2.52", "192.0.2.53"}) {
		t.Error("a reordered server list is drift, not equivalence")
	}
	if sameServers([]string{"192.0.2.53"}, []string{"192.0.2.53", "192.0.2.52"}) {
		t.Error("different server sets must not compare equal")
	}
	if namespaceKey(".CORP-Y.EXAMPLE") != namespaceKey(" .corp-y.example ") {
		t.Error("namespace comparison must be case-insensitive and trimmed")
	}
}

func TestParseNrptList_ThreeFieldRowsCarryTheRuleName(t *testing.T) {
	got := parseNrptList("{A1B2}|.corp-y.example|192.0.2.52,192.0.2.53\n{C3D4}|.corp-x.example|10.0.0.5\n")
	if len(got) != 2 {
		t.Fatalf("len = %d, want 2 (got %+v)", len(got), got)
	}
	if got[0].Name != "{A1B2}" || got[0].Namespace != ".corp-y.example" || len(got[0].NameServers) != 2 {
		t.Errorf("row 0 = %+v", got[0])
	}
	if got[1].Name != "{C3D4}" || got[1].Namespace != ".corp-x.example" {
		t.Errorf("row 1 = %+v", got[1])
	}
}

// ---- Acquire -----------------------------------------------------------

// TestAcquire_NoneExist_AddsAll exercises the (a) case from the task:
// fresh-install NRPT, two desired rules → two Add-DnsClientNrptRule
// calls, one per desired rule.
func TestAcquire_FailedWriteIsNotReportedAsNoOp(t *testing.T) {
	for _, row := range []string{"", "rule|.corp.example|192.0.2.1", ".corp.example|192.0.2.1"} {
		g, logs, _ := newTestGuard(t, func(cmd string) (string, error) {
			if strings.HasPrefix(cmd, "Get-") {
				return row, nil
			}
			return "", errors.New("write failed")
		})
		g.Acquire(t.Context(), []config.NRPTRule{{Namespace: ".corp.example", NameServers: []string{"192.0.2.2"}}})
		for _, line := range logs.snapshot() {
			if strings.Contains(line, "already present") {
				t.Errorf("unresolved rule reported as present: %s", line)
			}
		}
	}
}

func TestAcquire_NoneExist_AddsAll(t *testing.T) {
	want := []config.NRPTRule{
		{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53", "192.0.2.52"}},
		{Namespace: ".corp-x.example", NameServers: []string{"192.0.2.53"}},
	}
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			return "", nil // fresh install → empty output
		case strings.Contains(cmd, "Add-DnsClientNrptRule"):
			return "", nil
		}
		return "", errors.New("unexpected command: " + cmd)
	})
	g.Acquire(context.Background(), want)

	if got := stub.callCount("Get-DnsClientNrptRule"); got != 1 {
		t.Errorf("list calls = %d, want 1", got)
	}
	if got := stub.callCount("Add-DnsClientNrptRule"); got != 2 {
		t.Errorf("add calls = %d, want 2", got)
	}
	// Both desired namespaces must appear in some Add command.
	for _, wantNS := range []string{".corp-y.example", ".corp-x.example"} {
		found := false
		for _, c := range stub.callsSnapshot() {
			if strings.Contains(c, "Add-DnsClientNrptRule") && strings.Contains(c, wantNS) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("no Add call for namespace %q; calls: %v", wantNS, stub.callsSnapshot())
		}
	}
}

// TestAcquire_AllPresent_NoOp exercises the (b) case: every desired
// rule already matches an existing NRPT entry → zero Add calls.
func TestAcquire_AllPresent_NoOp(t *testing.T) {
	want := []config.NRPTRule{
		{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53", "192.0.2.52"}},
		{Namespace: ".corp-x.example", NameServers: []string{"192.0.2.53"}},
	}
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			return "{R1}|.corp-y.example|192.0.2.53,192.0.2.52\n" +
				"{R2}|.corp-x.example|192.0.2.53\n", nil
		}
		return "", errors.New("unexpected command: " + cmd)
	})
	g.Acquire(context.Background(), want)

	if got := stub.callCount("Get-DnsClientNrptRule"); got != 1 {
		t.Errorf("list calls = %d, want 1", got)
	}
	if got := stub.callCount("Add-DnsClientNrptRule"); got != 0 {
		t.Errorf("add calls = %d, want 0 (everything already present)", got)
	}
	if got := stub.callCount("Set-DnsClientNrptRule"); got != 0 {
		t.Errorf("set calls = %d, want 0 (everything already present in the same order)", got)
	}
}

// TestAcquire_PartialPresent_AddsMissingOnly is the warm-up for the (c)
// WatchRuntime test below: one of two desired rules exists, the other is
// missing → exactly one Add call, for the missing one.
func TestAcquire_PartialPresent_AddsMissingOnly(t *testing.T) {
	want := []config.NRPTRule{
		{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53", "192.0.2.52"}},
		{Namespace: ".corp-x.example", NameServers: []string{"192.0.2.53"}},
	}
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			return ".corp-y.example|192.0.2.53,192.0.2.52\n", nil
		case strings.Contains(cmd, "Add-DnsClientNrptRule"):
			return "", nil
		}
		return "", errors.New("unexpected command: " + cmd)
	})
	g.Acquire(context.Background(), want)

	if got := stub.callCount("Add-DnsClientNrptRule"); got != 1 {
		t.Errorf("add calls = %d, want 1 (only .corp-x.example missing)", got)
	}
	for _, c := range stub.callsSnapshot() {
		if strings.Contains(c, "Add-DnsClientNrptRule") && !strings.Contains(c, ".corp-x.example") {
			t.Errorf("Add call should target .corp-x.example, got: %s", c)
		}
		if strings.Contains(c, "Add-DnsClientNrptRule") && strings.Contains(c, ".corp-y.example") {
			t.Errorf("must not re-Add .corp-y.example (already present): %s", c)
		}
	}
}

// TestAcquire_EmptyRulesIsNoOp guards the cheap-exit path.
func TestAcquire_EmptyRulesIsNoOp(t *testing.T) {
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		t.Fatalf("must not shell out when rules is empty; got: %s", cmd)
		return "", nil
	})
	g.Acquire(context.Background(), nil)
	if len(stub.callsSnapshot()) != 0 {
		t.Errorf("calls = %d, want 0", len(stub.callsSnapshot()))
	}
}

// TestAcquire_ListFailureAborts ensures we do NOT issue blind Add calls
// when the existing-rules snapshot fails to load — that would duplicate
// every desired rule on each tick and clutter NRPT.
func TestAcquire_ListFailureAborts(t *testing.T) {
	g, rl, stub := newTestGuard(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "Get-DnsClientNrptRule") {
			return "", errors.New("access denied")
		}
		t.Fatalf("must not Add when list failed; got: %s", cmd)
		return "", nil
	})
	g.Acquire(context.Background(), []config.NRPTRule{
		{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53"}},
	})
	if got := stub.callCount("Add-DnsClientNrptRule"); got != 0 {
		t.Errorf("Add calls = %d, want 0 (list failed)", got)
	}
	var sawWarn bool
	for _, l := range rl.snapshot() {
		if strings.HasPrefix(l, "warn:") && strings.Contains(l, "Get-DnsClientNrptRule failed") {
			sawWarn = true
			break
		}
	}
	if !sawWarn {
		t.Errorf("expected warn log on list failure; got: %v", rl.snapshot())
	}
}

// TestAcquire_AddFailureContinuesSweep — a single Add cmdlet error must
// not abort the remaining rules. Important for the case where one of
// two namespaces is malformed/duplicated server-side: we still want the
// healthy one applied.
func TestAcquire_AddFailureContinuesSweep(t *testing.T) {
	want := []config.NRPTRule{
		{Namespace: ".broken.ru", NameServers: []string{"192.0.2.53"}},
		{Namespace: ".ok.ru", NameServers: []string{"192.0.2.53"}},
	}
	g, rl, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			return "", nil
		case strings.Contains(cmd, ".broken.ru"):
			return "", errors.New("Add-DnsClientNrptRule: Invalid namespace")
		case strings.Contains(cmd, ".ok.ru"):
			return "", nil
		}
		return "", errors.New("unexpected: " + cmd)
	})
	g.Acquire(context.Background(), want)
	if got := stub.callCount("Add-DnsClientNrptRule"); got != 2 {
		t.Errorf("Add calls = %d, want 2 (both attempted even after first fails)", got)
	}
	var sawBrokenWarn bool
	for _, l := range rl.snapshot() {
		if strings.HasPrefix(l, "warn:") && strings.Contains(l, ".broken.ru") {
			sawBrokenWarn = true
			break
		}
	}
	if !sawBrokenWarn {
		t.Errorf("expected warn log for .broken.ru; got: %v", rl.snapshot())
	}
}

// ---- WatchRuntime ------------------------------------------------------

// TestWatchRuntime_TickReAcquiresMissing exercises the (c) case: rules
// drift mid-session (someone removed `.corp-x.example` via
// Remove-DnsClientNrptRule) → the next 30s tick re-adds it without
// touching the still-present `.corp-y.example`.
//
// Post-B82 this test specifically targets the **fallback pollLoop**
// branch: we inject a stubRegwatchSource that returns a setup error so
// WatchRuntime degrades to pollLoop, which honours watchInterval. The
// new event-driven path has its own dedicated tests
// (TestWatchRuntime_EventDrivenReAcquire / _SafetyTickerStillFires).
//
// TestWatchRuntime_TickReAcquiresMissing actually fires ticks: shrinks
// watchInterval via the test seam (var, not const) so the loop runs
// multiple Acquire cycles within a 200ms window. Each Acquire sees the
// same "partial state" stub (only .corp-y.example present) so each tick
// re-Adds the missing .corp-x.example. The assertion is that Add was
// called more than once — proving the ticker.C branch in pollLoop
// actually executes, not just the up-front seed.
//
// Previously this test used watchInterval=30s + ctx timeout=20ms, which
// fired ZERO ticks; the test name lied about what it covered.
func TestWatchRuntime_TickReAcquiresMissing(t *testing.T) {
	want := []config.NRPTRule{
		{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53"}},
		{Namespace: ".corp-x.example", NameServers: []string{"192.0.2.53"}},
	}
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			// Persistent partial state — the OS "forgets" .corp-x.example
			// every tick (simulating mid-session drift). Each Acquire
			// therefore Adds it again.
			return ".corp-y.example|192.0.2.53\n", nil
		case strings.Contains(cmd, "Add-DnsClientNrptRule"):
			return "", nil
		}
		return "", errors.New("unexpected: " + cmd)
	})

	// Force the legacy pollLoop branch by failing the regwatch setup.
	g.regwatchSrc = &stubRegwatchSource{
		err:      errors.New("stub: regwatch disabled for pollLoop test"),
		fellBack: regwatch.FellBack(true),
	}

	// Shrink the ticker so multiple ticks fire within the test window.
	// Restore on cleanup so other tests are not affected.
	saved := watchInterval
	watchInterval = 25 * time.Millisecond
	t.Cleanup(func() { watchInterval = saved })

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		g.WatchRuntime(ctx, want)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("WatchRuntime did not return after ctx cancel within 2s")
	}

	// Each Acquire-on-tick should re-Add the missing .corp-x.example. With
	// 25ms tick and 200ms window we expect ≥3 ticks (allowing scheduler
	// jitter). The exact count is timing-dependent, hence ≥ 2 — but the
	// REGRESSION guard is "did ANY tick fire?" → would catch a future
	// refactor that drops the ticker.C case.
	if got := stub.callCount("Add-DnsClientNrptRule"); got < 2 {
		t.Fatalf("Add calls = %d, want ≥ 2 (one per tick); ticker.C branch likely never fired", got)
	}
	if got := stub.callCount("Get-DnsClientNrptRule"); got < 2 {
		t.Fatalf("List calls = %d, want ≥ 2 (one per Acquire-on-tick)", got)
	}
}

// TestWatchRuntime_EmptyRulesIsNoOp guards the early-return.
func TestWatchRuntime_EmptyRulesIsNoOp(t *testing.T) {
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		t.Fatalf("must not shell out when rules is empty; got: %s", cmd)
		return "", nil
	})
	// Returns immediately without spawning the ticker — no ctx cancel
	// needed because the function returns before the loop starts.
	g.WatchRuntime(context.Background(), nil)
	if len(stub.callsSnapshot()) != 0 {
		t.Errorf("calls = %d, want 0", len(stub.callsSnapshot()))
	}
}

// ---- Release -----------------------------------------------------------

// TestRelease_IsNoOp pins the by-design no-op contract — NRPT rules
// must survive watchdog shutdown.
func TestRelease_IsNoOp(t *testing.T) {
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		t.Fatalf("Release must NOT shell out; got: %s", cmd)
		return "", nil
	})
	g.Release()
	if len(stub.callsSnapshot()) != 0 {
		t.Errorf("Release issued %d PS calls; want 0", len(stub.callsSnapshot()))
	}
}

// TestNew_NilLogIsSafe verifies that passing nil log does not panic on
// any logging path inside Acquire.
func TestNew_NilLogIsSafe(t *testing.T) {
	g := New(nil)
	g.nativeListFn = nil // never read the real registry in a unit test
	g.runPSFn = func(_ context.Context, cmd string) (string, error) {
		if strings.Contains(cmd, "Get-DnsClientNrptRule") {
			return "", nil
		}
		return "", nil
	}
	g.Acquire(context.Background(), []config.NRPTRule{
		{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53"}},
	})
}

// ---- WatchRuntime — event-driven (B82) --------------------------------

// waitForCalls polls stub.callCount(substr) until it reaches `want` or
// the deadline expires. Returns the final count. Used in event-driven
// tests where the Acquire is dispatched via the Debounce goroutine and
// timing-sensitive sleeps would race with scheduler jitter.
func waitForCalls(t *testing.T, stub *psStub, substr string, want int, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		got := stub.callCount(substr)
		if got >= want {
			return got
		}
		if time.Now().After(deadline) {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestWatchRuntime_EventDrivenReAcquire — one event on the regwatch
// channel triggers one Acquire (which in turn runs Get + Add for the
// missing rule). Proves the wiring from regwatch → Debounce → Acquire
// in the new WatchRuntime body actually fires.
func TestWatchRuntime_EventDrivenReAcquire(t *testing.T) {
	want := []config.NRPTRule{
		{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53"}},
	}
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			// Rule missing → Acquire will Add it.
			return "", nil
		case strings.Contains(cmd, "Add-DnsClientNrptRule"):
			return "", nil
		}
		return "", errors.New("unexpected: " + cmd)
	})

	events := make(chan struct{}, 4)
	src := &stubRegwatchSource{events: events}
	g.regwatchSrc = src
	// Long safety interval so the safety ticker does not fire during
	// the test window — we want to attribute the Acquire to the event,
	// not to the backup ticker.
	g.safetyInterval = 5 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		g.WatchRuntime(ctx, want)
		close(done)
	}()

	// Fire one event; Debounce will collapse to a single trailing-edge
	// signal ~250ms later. waitForCalls polls until the Acquire path
	// runs (or the deadline expires).
	events <- struct{}{}
	if got := waitForCalls(t, stub, "Add-DnsClientNrptRule", 1, 2*time.Second); got != 1 {
		t.Fatalf("Add calls = %d after 1 event, want 1", got)
	}
	if got := stub.callCount("Get-DnsClientNrptRule"); got != 1 {
		t.Errorf("Get calls = %d, want 1 (one Acquire = one list+add)", got)
	}

	if src.watchCount != 1 {
		t.Errorf("regwatch.Watch called %d times, want 1", src.watchCount)
	}
	spec := src.snapshotSpec()
	if !strings.Contains(spec.Path, "DnsPolicyConfig") {
		t.Errorf("Spec.Path = %q, want it to target DnsPolicyConfig", spec.Path)
	}
	if spec.Filter&regwatch.LastSet == 0 || spec.Filter&regwatch.Name == 0 {
		t.Errorf("Spec.Filter = 0x%x, want LastSet|Name (Name catches subkey deletion)", uint32(spec.Filter))
	}
	if !spec.WatchSubtree {
		t.Errorf("Spec.WatchSubtree = false, want true (NRPT rules live in per-GUID subkeys)")
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("WatchRuntime did not return after ctx cancel within 2s")
	}
}

// TestWatchRuntime_DebouncesBurst — fire 10 events in a tight burst,
// assert exactly 1 Acquire call. Validates that the 250ms trailing-edge
// debounce upstream of WatchRuntime's select loop collapses a deletion
// sweep (e.g. Remove-DnsClientNrptRule running across N rules) into a
// single re-Acquire instead of N redundant ones.
func TestWatchRuntime_DebouncesBurst(t *testing.T) {
	want := []config.NRPTRule{
		{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53"}},
	}
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			return "", nil
		case strings.Contains(cmd, "Add-DnsClientNrptRule"):
			return "", nil
		}
		return "", errors.New("unexpected: " + cmd)
	})

	events := make(chan struct{}, 16)
	g.regwatchSrc = &stubRegwatchSource{events: events}
	g.safetyInterval = 5 * time.Second

	// Tighten the debounce window so the test does not have to wait
	// half a second to confirm the trailing edge fired.
	savedDebounce := debounceWindow
	debounceWindow = 30 * time.Millisecond
	t.Cleanup(func() { debounceWindow = savedDebounce })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		g.WatchRuntime(ctx, want)
		close(done)
	}()

	// 10 events in ~5ms — well inside the 30ms debounce window.
	for i := 0; i < 10; i++ {
		events <- struct{}{}
	}

	// Wait for the first Acquire to complete.
	if got := waitForCalls(t, stub, "Add-DnsClientNrptRule", 1, 2*time.Second); got != 1 {
		t.Fatalf("Add calls = %d after burst, want 1 (debounce should collapse 10 → 1)", got)
	}

	// Sit quietly for several debounce windows — confirms no second
	// Acquire is queued. With trailing-edge debounce, once the timer
	// fires there should be no further activity until the next event.
	time.Sleep(150 * time.Millisecond)
	if got := stub.callCount("Add-DnsClientNrptRule"); got != 1 {
		t.Errorf("Add calls = %d after quiet period, want 1 (burst should have collapsed)", got)
	}

	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("WatchRuntime did not return after ctx cancel within 2s")
	}
}

// TestWatchRuntime_SetupFailureFallsBackToPoll — when regwatch.Watch
// returns an error, WatchRuntime logs INFO and runs pollLoop. Asserts
// (a) an INFO log line mentioning fallback, (b) the pollLoop ticker
// actually fires Acquire (proving pollLoop runs, not just returns
// silently).
func TestWatchRuntime_SetupFailureFallsBackToPoll(t *testing.T) {
	want := []config.NRPTRule{
		{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53"}},
	}
	g, rl, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			return "", nil
		case strings.Contains(cmd, "Add-DnsClientNrptRule"):
			return "", nil
		}
		return "", errors.New("unexpected: " + cmd)
	})

	g.regwatchSrc = &stubRegwatchSource{
		err:      errors.New("ACCESS_DENIED on hardened SKU"),
		fellBack: regwatch.FellBack(true),
	}

	// Shrink watchInterval so pollLoop ticks within the test window.
	saved := watchInterval
	watchInterval = 25 * time.Millisecond
	t.Cleanup(func() { watchInterval = saved })

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		g.WatchRuntime(ctx, want)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("WatchRuntime did not return after ctx cancel within 2s")
	}

	if got := stub.callCount("Add-DnsClientNrptRule"); got < 2 {
		t.Fatalf("Add calls = %d, want ≥ 2 (pollLoop ticker should have fired)", got)
	}

	var sawFallback bool
	for _, l := range rl.snapshot() {
		if strings.HasPrefix(l, "info:") && strings.Contains(l, "regwatch setup failed") {
			sawFallback = true
			break
		}
	}
	if !sawFallback {
		t.Errorf("expected INFO log about regwatch fallback; got: %v", rl.snapshot())
	}
}

// TestWatchRuntime_SafetyTickerStillFires — a silent regwatch source
// (no events ever delivered) does NOT block re-Acquires forever; the
// 30s safety ticker (shrunk to 25ms here) fires Acquire on its own
// cadence. This is the defense-in-depth invariant: even if the
// event-driven path goes quiet after thread-migration races or
// hardened-SKU permission revokes mid-session, we recover.
func TestWatchRuntime_SafetyTickerStillFires(t *testing.T) {
	want := []config.NRPTRule{
		{Namespace: ".corp-y.example", NameServers: []string{"192.0.2.53"}},
	}
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			return "", nil
		case strings.Contains(cmd, "Add-DnsClientNrptRule"):
			return "", nil
		}
		return "", errors.New("unexpected: " + cmd)
	})

	// Silent source: never closed, never written to. The only way
	// Acquire can run is via the safety ticker.
	events := make(chan struct{})
	g.regwatchSrc = &stubRegwatchSource{events: events}
	g.safetyInterval = 25 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	done := make(chan struct{})
	go func() {
		g.WatchRuntime(ctx, want)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("WatchRuntime did not return after ctx cancel within 2s")
	}

	if got := stub.callCount("Add-DnsClientNrptRule"); got < 2 {
		t.Fatalf("Add calls = %d, want ≥ 2 (safety ticker should fire repeatedly)", got)
	}
}
