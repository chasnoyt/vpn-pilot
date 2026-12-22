package orchestrator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/sbgen"
)

// perTagSelectorClient is a clash_api stub with independent state per selector
// tag — fail-closed drives one selector per client, so a single-value fake
// (fakeSelectorClient) cannot tell them apart.
type perTagSelectorClient struct {
	mu       sync.Mutex
	now      map[string]string
	puts     map[string][]string
	failRead bool
	failPut  bool
}

func newPerTagSelectorClient(initial map[string]string) *perTagSelectorClient {
	now := map[string]string{}
	for k, v := range initial {
		now[k] = v
	}
	return &perTagSelectorClient{now: now, puts: map[string][]string{}}
}

func (f *perTagSelectorClient) SelectorNow(_ context.Context, tag string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failRead {
		return "", fmt.Errorf("clash_api unreachable (fake)")
	}
	return f.now[tag], nil
}

func (f *perTagSelectorClient) SwitchSelector(_ context.Context, tag, outbound string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failPut {
		return fmt.Errorf("clash_api write refused (fake)")
	}
	f.now[tag] = outbound
	f.puts[tag] = append(f.puts[tag], outbound)
	return nil
}

func (f *perTagSelectorClient) member(tag string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now[tag]
}

func (f *perTagSelectorClient) writes(tag string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.puts[tag])
}

// stateActivator is a minimal activator whose Observe() the test drives.
type stateActivator struct {
	mu sync.Mutex
	st activator.State
}

func (s *stateActivator) set(st activator.State) {
	s.mu.Lock()
	s.st = st
	s.mu.Unlock()
}
func (s *stateActivator) Observe() activator.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st
}
func (s *stateActivator) Name() string { return "stub" }
func (s *stateActivator) Hint() string { return "" }
func (s *stateActivator) Restart()     {}
func (s *stateActivator) Start(context.Context, zerolog.Logger, *events.Bus) (<-chan struct{}, error) {
	return make(chan struct{}), nil
}
func (s *stateActivator) Stop(context.Context) error { return nil }

// failClosedHarness builds an orchestrator with fail-closed routing on, one
// watched client, and a stubbed clash_api.
func failClosedHarness(t *testing.T, client string, start activator.State) (*Orchestrator, *stateActivator, *perTagSelectorClient, *failClosedState) {
	t.Helper()
	cfg := &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
		Routing: config.Routing{OnClientDown: config.OnClientDownBlock},
	}
	act := &stateActivator{st: start}
	fake := newPerTagSelectorClient(map[string]string{sbgen.FailClosedSelectorTag(client): client})
	o := &Orchestrator{
		cfgPtr:           newConfigSnapshot(cfg),
		bus:              events.NewBus(),
		log:              zerolog.Nop(),
		clashFactory:     func() clashSelectorClient { return fake },
		proxyTransitions: newProxyTransitionTracker(),
	}
	o.setUnderlayClients([]clientEntry{{name: client, a: act}})
	return o, act, fake, newFailClosedState("p")
}

// A client that goes down must not have its routes cut on the first tick — a
// listener that returns within a couple of seconds never justified cutting
// traffic. The second consecutive down observation is the one that blocks.
func TestFailClosed_BlocksOnlyAfterConfirmedDown(t *testing.T) {
	o, act, fake, state := failClosedHarness(t, "karing", activator.StateUp)
	tag := sbgen.FailClosedSelectorTag("karing")
	ctx := context.Background()

	act.set(activator.StateDown)
	o.assertFailClosed(ctx, state)
	if got := fake.member(tag); got != "karing" {
		t.Fatalf("after one down tick selector = %q, want karing (debounce)", got)
	}

	o.assertFailClosed(ctx, state)
	if got := fake.member(tag); got != "block" {
		t.Fatalf("after %d down ticks selector = %q, want block", failClosedConfirmTicks, got)
	}

	// Staying down must not keep writing: one flip per transition.
	writes := fake.writes(tag)
	o.assertFailClosed(ctx, state)
	if fake.writes(tag) != writes {
		t.Errorf("a steady-down client must not be re-flipped every tick (writes %d -> %d)", writes, fake.writes(tag))
	}
}

// Recovery is not debounced: an Up verdict is proof the surface works, and
// holding traffic blocked after that would be the guard inventing an outage.
func TestFailClosed_RestoresImmediatelyOnUp(t *testing.T) {
	o, act, fake, state := failClosedHarness(t, "karing", activator.StateDown)
	tag := sbgen.FailClosedSelectorTag("karing")
	ctx := context.Background()

	for i := 0; i < failClosedConfirmTicks; i++ {
		o.assertFailClosed(ctx, state)
	}
	if got := fake.member(tag); got != "block" {
		t.Fatalf("selector = %q, want block before recovery", got)
	}

	act.set(activator.StateUp)
	o.assertFailClosed(ctx, state)
	if got := fake.member(tag); got != "karing" {
		t.Fatalf("selector = %q, want karing right after the client reports Up", got)
	}
}

// The release poll re-opens a held-down client as soon as it is Up, without
// waiting for the next tick (2026-10-04 07:53: AnyConnect Up at :35, corp DNS
// still rejected at :36, routes re-opened only on the :38 tick).
func TestFailClosed_ReleasePollReopensUpClientBetweenTicks(t *testing.T) {
	o, act, fake, state := failClosedHarness(t, "corp-ac", activator.StateDown)
	tag := sbgen.FailClosedSelectorTag("corp-ac")
	ctx := context.Background()

	for i := 0; i < failClosedConfirmTicks; i++ {
		o.assertFailClosed(ctx, state)
	}
	if got := fake.member(tag); got != "block" {
		t.Fatalf("selector = %q, want block before the client comes up", got)
	}

	o.releaseFailClosed(ctx, state) // still down: nothing to release
	if got := fake.member(tag); got != "block" {
		t.Fatalf("poll released a client that is still down: selector = %q", got)
	}

	act.set(activator.StateUp)
	o.releaseFailClosed(ctx, state)
	if got := fake.member(tag); got != "corp-ac" {
		t.Fatalf("selector = %q after the poll, want corp-ac (released without a tick)", got)
	}
	if state.verdict["corp-ac"] || o.routeHeldDown("corp-ac") {
		t.Errorf("verdict still down after release: state=%v routeDown=%v", state.verdict["corp-ac"], o.routeHeldDown("corp-ac"))
	}

	writes := fake.writes(tag)
	o.releaseFailClosed(ctx, state)
	if fake.writes(tag) != writes {
		t.Errorf("a released client must not be re-written by the poll (writes %d -> %d)", writes, fake.writes(tag))
	}
}

// The poll only ever releases: a client going down between ticks must still
// need failClosedConfirmTicks ticks before its routes are cut.
func TestFailClosed_ReleasePollNeverCountsTowardHold(t *testing.T) {
	o, act, fake, state := failClosedHarness(t, "corp-ac", activator.StateUp)
	tag := sbgen.FailClosedSelectorTag("corp-ac")
	ctx := context.Background()

	o.assertFailClosed(ctx, state) // Up: verdict recorded as not down
	act.set(activator.StateDown)
	o.assertFailClosed(ctx, state) // first down tick
	for i := 0; i < 20; i++ {
		o.releaseFailClosed(ctx, state)
	}
	if got := fake.member(tag); got != "corp-ac" {
		t.Fatalf("selector = %q after one down tick and many polls, want corp-ac (debounce intact)", got)
	}
	o.assertFailClosed(ctx, state) // second down tick
	if got := fake.member(tag); got != "block" {
		t.Fatalf("selector = %q after %d down ticks, want block", got, failClosedConfirmTicks)
	}
}

// A native client reconfiguring itself (Karing turning its own TUN off
// restarts the listener for a second or two) is a known-transient gap: it must
// not accumulate toward the block verdict.
func TestFailClosed_HoldsThroughProxyTransition(t *testing.T) {
	o, act, fake, state := failClosedHarness(t, "karing", activator.StateUp)
	tag := sbgen.FailClosedSelectorTag("karing")
	ctx := context.Background()

	act.set(activator.StateDown)
	o.proxyTransitions.mark("karing", time.Now())
	for i := 0; i < failClosedConfirmTicks+2; i++ {
		o.assertFailClosed(ctx, state)
	}
	if got := fake.member(tag); got != "karing" {
		t.Fatalf("selector = %q during a proxy transition, want karing (no cut on a known-transient gap)", got)
	}
}

// sing-box down / starting means the clash_api read fails. That is another
// surface's story (liveness), and guessing here would cut traffic on a
// supervisor-side blind spot.
func TestFailClosed_SilentWhenClashUnreachable(t *testing.T) {
	o, act, fake, state := failClosedHarness(t, "karing", activator.StateDown)
	tag := sbgen.FailClosedSelectorTag("karing")
	fake.failRead = true
	ctx := context.Background()

	act.set(activator.StateDown)
	for i := 0; i < failClosedConfirmTicks+1; i++ {
		o.assertFailClosed(ctx, state)
	}
	if fake.writes(tag) != 0 {
		t.Errorf("guard wrote %d times with an unreachable clash_api, want 0", fake.writes(tag))
	}
}

// Every state except Up means "traffic aimed here cannot leave", so a frozen
// or config-broken client blocks exactly like a down one.
func TestFailClosed_NonUpStatesBlock(t *testing.T) {
	for _, st := range []activator.State{activator.StateDown, activator.StateStarting, activator.StateFrozen, activator.StateConfigError} {
		o, act, fake, state := failClosedHarness(t, "karing", activator.StateUp)
		tag := sbgen.FailClosedSelectorTag("karing")
		act.set(st)
		for i := 0; i < failClosedConfirmTicks; i++ {
			o.assertFailClosed(context.Background(), state)
		}
		if got := fake.member(tag); got != "block" {
			t.Errorf("state %v: selector = %q, want block", st, got)
		}
	}
}

// The default egress client's confirmed outage must also arm the terminal
// drop rule-set (and recovery must disarm it): the selector flip alone
// rejects through the legacy block outbound, which storms; the armed
// rule-set is the flood-paced escape hatch. Non-egress clients never touch
// the file.
func TestFailClosed_ArmsDropRuleSetForDefaultEgress(t *testing.T) {
	o, act, _, state := failClosedHarness(t, "karing", activator.StateUp)
	dir := t.TempDir()
	o.cfg().SingBox.EffectivePath = filepath.Join(dir, "out.json")
	o.cfg().Clients = map[string]config.ClientSpec{
		"karing": {RunBy: config.RunByMaster, Type: config.TypeProxy, Path: "/bin/true", Port: 3067},
	}
	o.cfg().Profiles = map[string][]string{"p": {"karing"}}
	o.cfg().DefaultProfile = "p"
	ctx := context.Background()
	path := sbgen.FailClosedRuleSetPath(o.cfg())

	readRuleSet := func() string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read rule-set: %v", err)
		}
		return string(b)
	}

	// Up: the guard asserts the disarmed body even on a fresh file.
	o.assertFailClosed(ctx, state)
	if got := readRuleSet(); got != string(sbgen.FailClosedRuleSetDisarmed) {
		t.Fatalf("up: rule-set = %q, want disarmed", got)
	}

	act.set(activator.StateDown)
	o.assertFailClosed(ctx, state)
	if got := readRuleSet(); got != string(sbgen.FailClosedRuleSetDisarmed) {
		t.Fatalf("one down tick: rule-set = %q, want still disarmed (debounce)", got)
	}
	o.assertFailClosed(ctx, state)
	if got := readRuleSet(); got != string(sbgen.FailClosedRuleSetArmed) {
		t.Fatalf("confirmed down: rule-set = %q, want armed", got)
	}

	// Drift repair: a regen resetting the file mid-episode is re-armed.
	if err := os.WriteFile(path, sbgen.FailClosedRuleSetDisarmed, 0o600); err != nil {
		t.Fatal(err)
	}
	o.assertFailClosed(ctx, state)
	if got := readRuleSet(); got != string(sbgen.FailClosedRuleSetArmed) {
		t.Fatalf("after external reset: rule-set = %q, want re-armed", got)
	}

	act.set(activator.StateUp)
	o.assertFailClosed(ctx, state)
	if got := readRuleSet(); got != string(sbgen.FailClosedRuleSetDisarmed) {
		t.Fatalf("recovery: rule-set = %q, want disarmed", got)
	}
	// The DNS twin moves in lockstep: disarmed here, armed mid-episode.
	if b, err := os.ReadFile(sbgen.FailClosedDNSRuleSetPath(o.cfg())); err != nil || string(b) != string(sbgen.FailClosedDNSRuleSetDisarmed) {
		t.Fatalf("recovery: dns rule-set = %q (err %v), want disarmed", b, err)
	}
	act.set(activator.StateDown)
	o.assertFailClosed(ctx, state)
	o.assertFailClosed(ctx, state)
	if b, err := os.ReadFile(sbgen.FailClosedDNSRuleSetPath(o.cfg())); err != nil || string(b) != string(sbgen.FailClosedDNSRuleSetArmed) {
		t.Fatalf("confirmed down: dns rule-set = %q (err %v), want armed", b, err)
	}
}

// Early arm: an in-band flow-failure burst arms the drop layer immediately —
// including the half-alive mode where the probe still reports Up (port
// answers, tunnel rejects; 2026-08-31 08:36) — and the arm self-expires
// unless the confirmed path takes over.
func TestFailClosed_EarlyArmOnFlowFailureBurst(t *testing.T) {
	o, act, _, state := failClosedHarness(t, "karing", activator.StateUp)
	dir := t.TempDir()
	o.cfg().SingBox.EffectivePath = filepath.Join(dir, "out.json")
	o.cfg().Clients = map[string]config.ClientSpec{
		"karing": {RunBy: config.RunByMaster, Type: config.TypeProxy, Path: "/bin/true", Port: 3067},
	}
	o.cfg().Profiles = map[string][]string{"p": {"karing"}}
	o.cfg().DefaultProfile = "p"
	ctx := context.Background()
	routePath := sbgen.FailClosedRuleSetPath(o.cfg())
	dnsPath := sbgen.FailClosedDNSRuleSetPath(o.cfg())

	read := func(path string) string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(b)
	}
	note := func(client string, uptime int64) {
		o.noteFailClosedFlowFailure(failClosedFlowFailure{client: client, uptimeSec: uptime}, state)
	}

	o.assertFailClosed(ctx, state) // materialise disarmed files

	// None of these may arm: failures of a non-egress client, failures too
	// sparse for the window, and lines without an uptime stamp.
	for i := int64(0); i < 10; i++ {
		note("other", 100+i)
	}
	for i := int64(0); i < 6; i++ {
		note("karing", 100+i*3*failClosedEarlyArmWindowSec)
	}
	for i := 0; i < 10; i++ {
		note("karing", -1)
	}
	if got := read(routePath); got != string(sbgen.FailClosedRuleSetDisarmed) {
		t.Fatalf("no real burst yet: rule-set = %q, want disarmed", got)
	}

	// A real burst arms both layers at once, probe verdict still Up.
	base := int64(9000)
	for i := int64(0); i < int64(failClosedEarlyArmThreshold); i++ {
		note("karing", base+i)
	}
	if got := read(routePath); got != string(sbgen.FailClosedRuleSetArmed) {
		t.Fatalf("burst: rule-set = %q, want armed", got)
	}
	if got := read(dnsPath); got != string(sbgen.FailClosedDNSRuleSetArmed) {
		t.Fatalf("burst: dns rule-set = %q, want armed", got)
	}

	// Ticks with an Up probe keep the early arm while the TTL holds…
	o.assertFailClosed(ctx, state)
	if got := read(routePath); got != string(sbgen.FailClosedRuleSetArmed) {
		t.Fatalf("within TTL: rule-set = %q, want still armed", got)
	}
	// …and expiry disarms without a confirmed outage.
	state.earlyArmUntil = time.Now().Add(-time.Second)
	o.assertFailClosed(ctx, state)
	if got := read(routePath); got != string(sbgen.FailClosedRuleSetDisarmed) {
		t.Fatalf("TTL expired: rule-set = %q, want disarmed", got)
	}
	if got := read(dnsPath); got != string(sbgen.FailClosedDNSRuleSetDisarmed) {
		t.Fatalf("TTL expired: dns rule-set = %q, want disarmed", got)
	}

	// An early arm the confirmed path takes over survives TTL expiry and
	// disarms only on real recovery.
	for i := int64(0); i < int64(failClosedEarlyArmThreshold); i++ {
		note("karing", base+100+i)
	}
	act.set(activator.StateDown)
	o.assertFailClosed(ctx, state)
	o.assertFailClosed(ctx, state) // confirm ticks
	state.earlyArmUntil = time.Now().Add(-time.Second)
	o.assertFailClosed(ctx, state)
	if got := read(routePath); got != string(sbgen.FailClosedRuleSetArmed) {
		t.Fatalf("confirmed takeover: rule-set = %q, want still armed after TTL", got)
	}
	act.set(activator.StateUp)
	o.assertFailClosed(ctx, state)
	if got := read(routePath); got != string(sbgen.FailClosedRuleSetDisarmed) {
		t.Fatalf("recovery: rule-set = %q, want disarmed", got)
	}
}

// The guard is opt-in: with routing.on_client_down at its default the loop
// never starts, so nothing about today's behaviour changes.
func TestFailClosed_GuardOffByDefault(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
		Routing: config.Routing{OnClientDown: config.OnClientDownPass},
	}
	if cfg.FailClosedOnClientDown() {
		t.Fatal("pass mode must not enable fail-closed routing")
	}
	fake := newPerTagSelectorClient(nil)
	o := &Orchestrator{
		cfgPtr:       newConfigSnapshot(cfg),
		bus:          events.NewBus(),
		log:          zerolog.Nop(),
		clashFactory: func() clashSelectorClient { return fake },
	}
	o.setUnderlayClients([]clientEntry{{name: "karing", a: &stateActivator{st: activator.StateDown}}})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if ch := o.startFailClosedGuard(ctx, "p"); ch != nil {
		t.Error("fail-closed guard must not start in pass mode")
	}
	time.Sleep(20 * time.Millisecond)
	if fake.writes(sbgen.FailClosedSelectorTag("karing")) != 0 {
		t.Error("fail-closed guard must not touch selectors in pass mode")
	}
}
