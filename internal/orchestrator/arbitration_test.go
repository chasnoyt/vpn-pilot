package orchestrator

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/journal"
	"singbox-watchdog/internal/routediag"
)

const arbTUN = "VPN Pilot (sing-box-tun)"

func arbiterTestSnap(tunAlias, owner string) routediag.Snapshot {
	return routediag.Snapshot{
		DefaultRoutes: []routediag.Route{{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: owner}},
		IPInterfaces: []routediag.IPInterface{
			{InterfaceAlias: tunAlias, InterfaceIndex: 42, AddressFamily: "IPv4"},
			{InterfaceAlias: tunAlias, InterfaceIndex: 42, AddressFamily: "IPv6"},
		},
		Adapters: []discover.Adapter{
			{Name: tunAlias, Kind: discover.KindWinTun, Up: true},
			{Name: owner, Kind: discover.KindWinTun, Up: true},
		},
	}
}

func karingRouteStatus() ownershipStatus {
	return ownershipStatus{routeFindings: []events.ConfigFinding{{
		Level:   routediag.LevelWarn,
		Field:   "routes.default",
		Client:  "karing",
		Message: `default route is currently owned by "Karing TUN Network Adapter", not the configured sing-box TUN`,
	}}}
}

func fullVPNRouteStatus() ownershipStatus {
	return ownershipStatus{routeFindings: []events.ConfigFinding{{
		Level:   routediag.LevelWarn,
		Field:   "routes.default",
		Message: `default route is currently owned by "OpenVPN TAP-Windows6", not the configured sing-box TUN`,
	}}}
}

func swapArbiterSeams(t *testing.T, boost func(context.Context, int, string, int) error, disable, enable func(context.Context, string) error) {
	t.Helper()
	ob, od, oe := arbiterBoostMetricFn, arbiterDisableFn, arbiterEnableFn
	if boost != nil {
		arbiterBoostMetricFn = boost
	}
	if disable != nil {
		arbiterDisableFn = disable
	}
	if enable != nil {
		arbiterEnableFn = enable
	}
	t.Cleanup(func() { arbiterBoostMetricFn, arbiterDisableFn, arbiterEnableFn = ob, od, oe })
}

func arbiterCfg(t *testing.T, mode string, autoStop bool) *config.Config {
	t.Helper()
	cfg := ownershipMixedKaringConfig()
	cfg.SingBox.TUNInterface = arbTUN
	cfg.Supervisor.RouteArbitration = mode
	cfg.Supervisor.AutoStopOnRouteConflict = autoStop
	return cfg
}

func TestArbitration_ProxySelfTun_BoostAtStreak2(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())

	boosts := 0
	var disables []string
	swapArbiterSeams(t,
		func(context.Context, int, string, int) error { boosts++; return nil },
		func(_ context.Context, a string) error { disables = append(disables, a); return nil },
		nil)

	snap := arbiterTestSnap(arbTUN, "Karing TUN Network Adapter")
	status := karingRouteStatus()
	state := newOwnershipMonitorState()

	o.arbitrate(context.Background(), "default", status, snap, state)
	if boosts != 0 || len(disables) != 0 {
		t.Fatalf("no action expected at streak 1: boosts=%d disables=%v", boosts, disables)
	}
	o.arbitrate(context.Background(), "default", status, snap, state)
	if boosts == 0 {
		t.Fatalf("expected sing-box TUN metric boost at streak 2")
	}
	if len(disables) != 0 {
		t.Fatalf("disable must NOT fire at streak 2, got %v", disables)
	}
}

func TestArbitration_ProxySelfTun_DisableAtStreak4(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())

	var disables []string
	swapArbiterSeams(t,
		func(context.Context, int, string, int) error { return nil },
		func(_ context.Context, a string) error { disables = append(disables, a); return nil },
		nil)

	snap := arbiterTestSnap(arbTUN, "Karing TUN Network Adapter")
	status := karingRouteStatus()
	state := newOwnershipMonitorState()
	for i := 0; i < 4; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	if len(disables) != 1 || disables[0] != "Karing TUN Network Adapter" {
		t.Fatalf("expected exactly one Disable of the Karing TUN at streak 4, got %v", disables)
	}
	// The disabled adapter is tracked for restore on shutdown / switch.
	o.arbiterMu.Lock()
	_, tracked := o.arbiterDisabled["Karing TUN Network Adapter"]
	o.arbiterMu.Unlock()
	if !tracked {
		t.Fatal("Disabled adapter should be tracked in arbiterDisabled for restore")
	}
}

func TestArbitration_FullVPN_NoActionByDefault(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())

	boosts := 0
	var disables []string
	swapArbiterSeams(t,
		func(context.Context, int, string, int) error { boosts++; return nil },
		func(_ context.Context, a string) error { disables = append(disables, a); return nil },
		nil)

	snap := arbiterTestSnap(arbTUN, "OpenVPN TAP-Windows6")
	status := fullVPNRouteStatus()
	state := newOwnershipMonitorState()
	for i := 0; i < 5; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	if boosts != 0 || len(disables) != 0 {
		t.Fatalf("full-VPN owner must never be boosted/disabled by default: boosts=%d disables=%v", boosts, disables)
	}
	select {
	case <-o.singboxStopCh:
		t.Fatal("sing-box must NOT be stopped when auto_stop_on_route_conflict is false")
	default:
	}
}

func TestArbitration_FullVPN_StopWhenOptIn(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, true)
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())
	swapArbiterSeams(t,
		func(context.Context, int, string, int) error { return nil },
		func(context.Context, string) error { return nil }, nil)

	snap := arbiterTestSnap(arbTUN, "OpenVPN TAP-Windows6")
	status := fullVPNRouteStatus()
	state := newOwnershipMonitorState()
	o.arbitrate(context.Background(), "default", status, snap, state) // streak 1
	o.arbitrate(context.Background(), "default", status, snap, state) // streak 2 → stop
	select {
	case <-o.singboxStopCh:
	default:
		t.Fatal("expected sing-box stop request at streak 2 with auto_stop_on_route_conflict")
	}
}

func TestArbitration_StreakResetsOnClearTick(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())

	boosts := 0
	var disables []string
	swapArbiterSeams(t,
		func(context.Context, int, string, int) error { boosts++; return nil },
		func(_ context.Context, a string) error { disables = append(disables, a); return nil },
		nil)

	snap := arbiterTestSnap(arbTUN, "Karing TUN Network Adapter")
	status := karingRouteStatus()
	state := newOwnershipMonitorState()

	o.arbitrate(context.Background(), "default", status, snap, state)            // streak 1
	o.arbitrate(context.Background(), "default", ownershipStatus{}, snap, state) // clear → reset
	o.arbitrate(context.Background(), "default", status, snap, state)            // streak 1 again
	if boosts != 0 || len(disables) != 0 {
		t.Fatalf("flapping conflict must never reach an action: boosts=%d disables=%v", boosts, disables)
	}
}

func TestArbitration_PassiveModeNeverActs(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationPassive, true) // even with auto_stop set
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())

	boosts := 0
	var disables []string
	swapArbiterSeams(t,
		func(context.Context, int, string, int) error { boosts++; return nil },
		func(_ context.Context, a string) error { disables = append(disables, a); return nil },
		nil)

	snap := arbiterTestSnap(arbTUN, "Karing TUN Network Adapter")
	status := karingRouteStatus()
	state := newOwnershipMonitorState()
	for i := 0; i < 10; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	if boosts != 0 || len(disables) != 0 {
		t.Fatalf("passive mode must never mutate OS state: boosts=%d disables=%v", boosts, disables)
	}
	select {
	case <-o.singboxStopCh:
		t.Fatal("passive mode must never stop sing-box")
	default:
	}
}

func TestArbitration_RestoresDisabledAdaptersOnShutdown(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())

	var enabled []string
	swapArbiterSeams(t, nil, nil,
		func(_ context.Context, a string) error { enabled = append(enabled, a); return nil })

	o.markArbiterDisabled("Karing TUN Network Adapter", "karing")
	o.restoreArbiterDisabled(context.Background())

	if len(enabled) != 1 || enabled[0] != "Karing TUN Network Adapter" {
		t.Fatalf("shutdown must re-Enable the Disabled adapter, got %v", enabled)
	}
	o.arbiterMu.Lock()
	n := len(o.arbiterDisabled)
	o.arbiterMu.Unlock()
	if n != 0 {
		t.Fatalf("restored adapters should be cleared from tracking, %d remain", n)
	}
}

func TestArbitration_RestoresOnProfileSwitchWhenClientLeaves(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	cfg.Profiles["noproxy"] = []string{} // a profile without karing
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())

	var enabled []string
	swapArbiterSeams(t, nil, nil,
		func(_ context.Context, a string) error { enabled = append(enabled, a); return nil })

	o.markArbiterDisabled("Karing TUN Network Adapter", "karing")
	o.restoreArbiterDisabledForSwitch(context.Background(), "noproxy")
	if len(enabled) != 1 || enabled[0] != "Karing TUN Network Adapter" {
		t.Fatalf("switching to a karing-less profile must re-Enable the Karing TUN, got %v", enabled)
	}
}

func TestArbitration_KeepsDisabledWhenClientStaysInProfile(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	cfg.Profiles["withkaring"] = []string{"karing"}
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())

	var enabled []string
	swapArbiterSeams(t, nil, nil,
		func(_ context.Context, a string) error { enabled = append(enabled, a); return nil })

	o.markArbiterDisabled("Karing TUN Network Adapter", "karing")
	o.restoreArbiterDisabledForSwitch(context.Background(), "withkaring")
	if len(enabled) != 0 {
		t.Fatalf("karing still in the active profile — its TUN must stay Disabled, got re-Enable %v", enabled)
	}
}

// B26: a tier-3 Disable writes an adapter_disable journal record; the
// shutdown restore writes the matching adapter_enable. A crash between the
// two leaves the record unmatched for `watchdog recover`.
func TestArbitration_DisableIsJournaled(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())
	jpath := filepath.Join(t.TempDir(), "journal.jsonl")
	o.SetJournal(journal.New(jpath))

	swapArbiterSeams(t,
		func(context.Context, int, string, int) error { return nil },
		func(context.Context, string) error { return nil },
		func(context.Context, string) error { return nil })

	snap := arbiterTestSnap(arbTUN, "Karing TUN Network Adapter")
	status := karingRouteStatus()
	state := newOwnershipMonitorState()
	for i := 0; i < 4; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}

	unmatched, err := journal.ReadUnmatched(jpath)
	if err != nil {
		t.Fatal(err)
	}
	if len(unmatched) != 1 || unmatched[0].Key != "Karing TUN Network Adapter" {
		t.Fatalf("after tier-3 disable want 1 unmatched record, got %+v", unmatched)
	}

	o.restoreArbiterDisabled(context.Background())

	unmatched, err = journal.ReadUnmatched(jpath)
	if err != nil {
		t.Fatal(err)
	}
	if len(unmatched) != 0 {
		t.Fatalf("after restore journal must be matched, got %+v", unmatched)
	}
}

// unknownOwnerRouteStatus mimics the Wi-Fi storm finding: routes.default
// conflict with no client matched (proxyClientsForOwnershipText finds none).
func unknownOwnerRouteStatus() ownershipStatus {
	return ownershipStatus{routeFindings: []events.ConfigFinding{{
		Level:   routediag.LevelWarn,
		Field:   "routes.default",
		Message: `IPv4 default route is currently owned by "Wi-Fi"`,
	}}}
}

func TestArbitration_UnknownOwner_RestartAtStreak3(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	cmds := events.NewCommands()
	o := New(cfg, bus, cmds, zerolog.Nop())

	snap := arbiterTestSnap(arbTUN, "Wi-Fi")
	status := unknownOwnerRouteStatus()
	state := newOwnershipMonitorState()

	for i := 0; i < 2; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	select {
	case cmd := <-cmds.In:
		t.Fatalf("no restart expected before streak 3, got %T", cmd)
	default:
	}

	o.arbitrate(context.Background(), "default", status, snap, state)
	select {
	case cmd := <-cmds.In:
		if _, ok := cmd.(events.CmdRestart); !ok {
			t.Fatalf("want CmdRestart, got %T", cmd)
		}
	default:
		t.Fatal("expected CmdRestart at streak 3")
	}
	if state.lastArbRestart.IsZero() {
		t.Fatal("lastArbRestart must be stamped")
	}

	// Persisting conflict: stage-gate blocks a second restart this episode.
	o.arbitrate(context.Background(), "default", status, snap, state)
	select {
	case cmd := <-cmds.In:
		t.Fatalf("stage gate must block a second restart, got %T", cmd)
	default:
	}
}

func TestArbitration_UnknownOwner_RateLimitedAcrossEpisodes(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	cmds := events.NewCommands()
	o := New(cfg, bus, cmds, zerolog.Nop())

	snap := arbiterTestSnap(arbTUN, "Wi-Fi")
	status := unknownOwnerRouteStatus()
	state := newOwnershipMonitorState()
	state.lastArbRestart = time.Now().Add(-time.Minute) // recent episode

	for i := 0; i < 4; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	select {
	case cmd := <-cmds.In:
		t.Fatalf("rate limit must block restart, got %T", cmd)
	default:
	}

	// Past the rate-limit window the restart goes through again.
	state.lastArbRestart = time.Now().Add(-arbRestartMinInterval - time.Minute)
	state.resetArbitration()
	for i := 0; i < 3; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	select {
	case cmd := <-cmds.In:
		if _, ok := cmd.(events.CmdRestart); !ok {
			t.Fatalf("want CmdRestart, got %T", cmd)
		}
	default:
		t.Fatal("expected restart after the rate-limit window")
	}
}

func TestArbitration_UnknownOwner_NoRestartWithoutTUN(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	cmds := events.NewCommands()
	o := New(cfg, bus, cmds, zerolog.Nop())

	// Snapshot WITHOUT the sing-box TUN: sing-box is down on purpose.
	snap := routediag.Snapshot{
		DefaultRoutes: []routediag.Route{{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Wi-Fi"}},
	}
	status := unknownOwnerRouteStatus()
	state := newOwnershipMonitorState()

	for i := 0; i < 5; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	select {
	case cmd := <-cmds.In:
		t.Fatalf("absent TUN must suppress restart, got %T", cmd)
	default:
	}
}

func TestArbitration_FullVPNClient_NeverRestarted(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	cmds := events.NewCommands()
	o := New(cfg, bus, cmds, zerolog.Nop())

	// Client matched (full-VPN) - the user's deliberate channel.
	status := ownershipStatus{routeFindings: []events.ConfigFinding{{
		Level:   routediag.LevelWarn,
		Field:   "routes.default",
		Client:  "ac-corp",
		Message: `IPv4 Pilot route MISSING - "OpenVPN TAP-Windows6" captured the default route before Pilot started`,
	}}}
	snap := arbiterTestSnap(arbTUN, "OpenVPN TAP-Windows6")
	state := newOwnershipMonitorState()

	for i := 0; i < 5; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	select {
	case cmd := <-cmds.In:
		t.Fatalf("client-owned route must never trigger restart, got %T", cmd)
	default:
	}
}

// noRestartQueued fails the test when the arbiter enqueued any command.
func noRestartQueued(t *testing.T, cmds *events.Commands, why string) {
	t.Helper()
	select {
	case cmd := <-cmds.In:
		t.Fatalf("%s, got %T", why, cmd)
	default:
	}
}

// During a long Wi-Fi outage the arbiter used to restart sing-box every 5 min
// ("unknown owner \"\""), tearing the tunnels down each time. Offline ticks
// must neither act nor count toward the streak, and the pause is logged once.
func TestArbitration_NoUplink_PausesAndStartsAfreshWhenItReturns(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	cmds := events.NewCommands()
	var logBuf bytes.Buffer
	o := New(cfg, bus, cmds, zerolog.New(&logBuf))
	gate := newFakeUplink()
	o.SetUplinkGate(gate)
	gate.set(true)

	snap := arbiterTestSnap(arbTUN, "Wi-Fi")
	status := unknownOwnerRouteStatus()
	state := newOwnershipMonitorState()

	for i := 0; i < 6; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	noRestartQueued(t, cmds, "no restart while the uplink is offline")
	if n := strings.Count(logBuf.String(), "route arbitration: paused"); n != 1 {
		t.Fatalf("pause must be logged once per outage, got %d:\n%s", n, logBuf.String())
	}

	gate.set(false)
	for i := 0; i < 2; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	noRestartQueued(t, cmds, "offline ticks must not count toward the streak")
	o.arbitrate(context.Background(), "default", status, snap, state)
	select {
	case cmd := <-cmds.In:
		if _, ok := cmd.(events.CmdRestart); !ok {
			t.Fatalf("want CmdRestart, got %T", cmd)
		}
	default:
		t.Fatal("expected CmdRestart at the third online tick")
	}
}

// No adapter holds a default route (the gateway is gone, whatever the uplink
// gate says): nothing to reclaim from, so no restart.
func TestArbitration_NoDefaultRouteHolder_NoRestart(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationActive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	cmds := events.NewCommands()
	o := New(cfg, bus, cmds, zerolog.Nop())

	snap := arbiterTestSnap(arbTUN, "Wi-Fi")
	snap.DefaultRoutes = nil
	status := ownershipStatus{routeFindings: []events.ConfigFinding{{
		Level:   routediag.LevelWarn,
		Field:   "routes.default",
		Message: "default route owner is unknown",
	}}}
	state := newOwnershipMonitorState()

	for i := 0; i < 5; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	noRestartQueued(t, cmds, "no default-route holder must suppress restart")
}

func TestArbitration_UnknownOwner_PassiveNoRestart(t *testing.T) {
	cfg := arbiterCfg(t, config.RouteArbitrationPassive, false)
	bus := events.NewBus()
	defer drainBus(bus)()
	cmds := events.NewCommands()
	o := New(cfg, bus, cmds, zerolog.Nop())

	snap := arbiterTestSnap(arbTUN, "Wi-Fi")
	status := unknownOwnerRouteStatus()
	state := newOwnershipMonitorState()

	for i := 0; i < 5; i++ {
		o.arbitrate(context.Background(), "default", status, snap, state)
	}
	select {
	case cmd := <-cmds.In:
		t.Fatalf("passive mode must not restart, got %T", cmd)
	default:
	}
}
