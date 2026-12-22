package orchestrator

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/routediag"
)

func TestCurrentOwnershipConflictDetectsStolenDefaultRoute(t *testing.T) {
	cfg := ownershipTestConfig()
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	restore := stubOwnershipSnapshot(routediag.Snapshot{
		DefaultRoutes: []routediag.Route{{
			DestinationPrefix: "0.0.0.0/0",
			InterfaceAlias:    "OpenVPN TAP-Windows6",
		}},
		Adapters: []discover.Adapter{{
			Name: "OpenVPN TAP-Windows6",
			Kind: discover.KindOpenVPN,
			Up:   true,
		}},
	})
	defer restore()
	reason, ok := o.currentOwnershipConflict(context.Background(), "default")
	if !ok {
		t.Fatal("expected ownership conflict")
	}
	if !strings.Contains(reason, "OpenVPN TAP-Windows6") {
		t.Fatalf("reason = %q", reason)
	}
}

func TestCurrentOwnershipConflictIgnoresDNSOnlyWarning(t *testing.T) {
	cfg := ownershipTestConfig()
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	restore := stubOwnershipSnapshot(routediag.Snapshot{
		DefaultRoutes: []routediag.Route{{
			DestinationPrefix: "0.0.0.0/0",
			InterfaceAlias:    "VPN Pilot (sing-box-tun)",
		}},
		DNS: []routediag.DNSInterface{{
			InterfaceAlias:  "Karing TUN Network Adapter",
			ServerAddresses: []string{"10.0.0.1"},
		}},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Kind: discover.KindWinTun, Up: true},
			{Name: "Karing TUN Network Adapter", Kind: discover.KindWinTun, Up: true},
		},
	})
	defer restore()

	reason, ok := o.currentOwnershipConflict(context.Background(), "default")
	if ok {
		t.Fatalf("DNS-only warning should not be a route conflict: %q", reason)
	}
	status := o.currentOwnershipStatus(context.Background(), "default")
	if status.hasRouteConflict() {
		t.Fatalf("DNS-only warning should not be a route conflict: %#v", status)
	}
	if !status.hasAlertOnlyConflict() || !strings.Contains(status.alertOnlyReason(), "Karing TUN Network Adapter") {
		t.Fatalf("expected DNS-only alert for Karing adapter, got %#v", status)
	}
}

func TestCurrentOwnershipStatusIgnoresSingleKaringTUNRoleConflict(t *testing.T) {
	cfg := ownershipKaringConfig()
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	restore := stubOwnershipSnapshot(routediag.Snapshot{
		DefaultRoutes: []routediag.Route{{
			DestinationPrefix: "0.0.0.0/0",
			InterfaceAlias:    "VPN Pilot (sing-box-tun)",
		}},
		DNS: []routediag.DNSInterface{{
			InterfaceAlias:  "VPN Pilot (sing-box-tun)",
			ServerAddresses: []string{"1.1.1.1"},
		}},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Kind: discover.KindWinTun, Up: true},
			{Name: "Karing TUN Network Adapter", Kind: discover.KindWinTun, Up: true},
		},
	})
	defer restore()

	status := o.currentOwnershipStatus(context.Background(), "default")
	if status.hasRouteConflict() {
		t.Fatalf("Karing TUN role conflict should not be a route conflict: %#v", status)
	}
	if status.hasAlertOnlyConflict() {
		t.Fatalf("single-client Karing TUN role conflict should not alert: %#v", status)
	}
}

func TestCurrentOwnershipStatusTreatsMixedKaringTUNPresenceAsInfoOnly(t *testing.T) {
	cfg := ownershipMixedKaringConfig()
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	restore := stubOwnershipSnapshot(routediag.Snapshot{
		DefaultRoutes: []routediag.Route{{
			DestinationPrefix: "0.0.0.0/0",
			InterfaceAlias:    "VPN Pilot (sing-box-tun)",
		}},
		DNS: []routediag.DNSInterface{{
			InterfaceAlias:  "VPN Pilot (sing-box-tun)",
			ServerAddresses: []string{"1.1.1.1"},
		}},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Kind: discover.KindWinTun, Up: true},
			{Name: "Karing TUN Network Adapter", Kind: discover.KindWinTun, Up: true},
		},
	})
	defer restore()

	status := o.currentOwnershipStatus(context.Background(), "default")
	if status.hasRouteConflict() {
		t.Fatalf("Karing TUN role conflict should not be a route conflict: %#v", status)
	}
	if status.hasAlertOnlyConflict() {
		t.Fatalf("visible active Karing TUN should not alert unless it owns default route/DNS: %#v", status)
	}
}

func TestCurrentOwnershipStatusTargetsKaringDefaultRouteOwner(t *testing.T) {
	cfg := ownershipMixedKaringConfig()
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	restore := stubOwnershipSnapshot(routediag.Snapshot{
		DefaultRoutes: []routediag.Route{{
			DestinationPrefix: "0.0.0.0/0",
			InterfaceAlias:    "Karing TUN Network Adapter",
		}},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Kind: discover.KindWinTun, Up: true},
			{Name: "Karing TUN Network Adapter", Kind: discover.KindWinTun, Up: true},
		},
	})
	defer restore()

	status := o.currentOwnershipStatus(context.Background(), "default")
	if len(status.routeFindings) != 1 {
		t.Fatalf("expected one route finding, got %#v", status)
	}
	f := status.routeFindings[0]
	if f.Client != "karing" {
		t.Fatalf("route owner should target karing, got %#v", f)
	}
	if !strings.Contains(f.Suggestion, "Turn off Karing TUN mode") || !strings.Contains(f.Suggestion, "Keep Karing system proxy ON") {
		t.Fatalf("route owner should carry proxy TUN action, got %#v", f)
	}
}

func TestCurrentOwnershipStatusTreatsKaringDefaultRouteCoveredByPilotSplitAsInfo(t *testing.T) {
	cfg := ownershipMixedKaringConfig()
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	restore := stubOwnershipSnapshot(routediag.Snapshot{
		DefaultRoutes: []routediag.Route{{
			DestinationPrefix: "0.0.0.0/0",
			InterfaceAlias:    "Karing TUN Network Adapter",
			RouteMetric:       0,
			InterfaceMetric:   0,
		}},
		OwnerRoutes: []routediag.Route{
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", RouteMetric: 1, InterfaceMetric: 1},
			{DestinationPrefix: "128.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", RouteMetric: 1, InterfaceMetric: 1},
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Karing TUN Network Adapter", RouteMetric: 0, InterfaceMetric: 0},
		},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Kind: discover.KindWinTun, Up: true},
			{Name: "Karing TUN Network Adapter", Kind: discover.KindWinTun, Up: true},
		},
	})
	defer restore()

	status := o.currentOwnershipStatus(context.Background(), "default")
	if status.hasRouteConflict() {
		t.Fatalf("Karing /0 covered by Pilot /1 should not be a route conflict: %#v", status)
	}
}

func TestCurrentOwnershipStatusTargetsProxyDNSOwnerWithSchematicAction(t *testing.T) {
	cfg := ownershipMixedKaringConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["default"] = []string{"karing", "v2rayn", "openvpn"}
	o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
	restore := stubOwnershipSnapshot(routediag.Snapshot{
		DefaultRoutes: []routediag.Route{{
			DestinationPrefix: "0.0.0.0/0",
			InterfaceAlias:    "VPN Pilot (sing-box-tun)",
		}},
		DNS: []routediag.DNSInterface{{
			InterfaceAlias:  "v2rayN TUN",
			ServerAddresses: []string{"10.10.0.2"},
		}},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Kind: discover.KindWinTun, Up: true},
			{Name: "v2rayN TUN", Kind: discover.KindWinTun, Up: true},
		},
	})
	defer restore()

	status := o.currentOwnershipStatus(context.Background(), "default")
	if len(status.alertOnlyFindings) != 1 {
		t.Fatalf("expected one DNS owner finding, got %#v", status)
	}
	f := status.alertOnlyFindings[0]
	if f.Client != "v2rayn" {
		t.Fatalf("DNS owner should target v2rayn, got %#v", f)
	}
	if f.Message != "DNS path: v2rayN DNS ACTIVE outside Pilot" {
		t.Fatalf("DNS owner issue = %q", f.Message)
	}
	if f.Suggestion != "Turn off v2rayN TUN mode and DNS. Keep v2rayN system proxy ON." {
		t.Fatalf("DNS owner action = %q", f.Suggestion)
	}
}

func TestEmitRouteOwnershipFindingsCreatesRuntimeAlertAndSuppressesDuplicate(t *testing.T) {
	bus := events.NewBus()
	o := New(ownershipTestConfig(), bus, events.NewCommands(), zerolog.Nop())
	state := newOwnershipMonitorState()
	status := ownershipStatus{
		routeFindings: []events.ConfigFinding{{
			Level:      routediag.LevelWarn,
			Field:      "routes.default",
			Message:    `default route is currently owned by "OpenVPN TAP-Windows6", not the configured sing-box TUN`,
			Suggestion: "disable full-tunnel mode in the competing client",
		}},
	}

	o.emitRouteOwnershipFindings(status, state)
	ev := <-bus.Events
	if ev.Kind != events.RuntimeAlert {
		t.Fatalf("event kind = %s, want runtime alert", ev.Kind)
	}
	if ev.RuntimeAlert.Field != "routes.default" || !strings.Contains(ev.RuntimeAlert.Message, "OpenVPN TAP-Windows6") {
		t.Fatalf("runtime alert not targeted at route ownership: %#v", ev.RuntimeAlert)
	}

	o.emitRouteOwnershipFindings(status, state)
	select {
	case ev := <-bus.Events:
		t.Fatalf("duplicate route ownership alert should be suppressed, got %#v", ev)
	default:
	}
}

func TestEmitRouteOwnershipFindingsClearsWhenRestored(t *testing.T) {
	bus := events.NewBus()
	o := New(ownershipTestConfig(), bus, events.NewCommands(), zerolog.Nop())
	state := newOwnershipMonitorState()
	status := ownershipStatus{
		routeFindings: []events.ConfigFinding{{
			Level:      routediag.LevelWarn,
			Field:      "routes.default",
			Message:    `default route is currently owned by "OpenVPN TAP-Windows6", not the configured sing-box TUN`,
			Suggestion: "disable full-tunnel mode in the competing client",
		}},
	}

	o.emitRouteOwnershipFindings(status, state)
	<-bus.Events
	o.emitRouteOwnershipFindings(ownershipStatus{}, state)
	ev := <-bus.Events

	if ev.Kind != events.RuntimeAlert {
		t.Fatalf("event kind = %s, want runtime alert clear", ev.Kind)
	}
	if ev.RuntimeAlert.Level != 0 || ev.RuntimeAlert.Field != "routes.default" {
		t.Fatalf("unexpected route clear alert: %#v", ev.RuntimeAlert)
	}
}

func TestEmitRouteOwnershipFindingsReplacesChangedOwner(t *testing.T) {
	bus := events.NewBus()
	o := New(ownershipMixedKaringConfig(), bus, events.NewCommands(), zerolog.Nop())
	state := newOwnershipMonitorState()
	karing := ownershipStatus{
		routeFindings: []events.ConfigFinding{{
			Level:      routediag.LevelWarn,
			Field:      "routes.default",
			Client:     "karing",
			Message:    `default route is currently owned by "Karing TUN Network Adapter", not the configured sing-box TUN`,
			Suggestion: "Turn off Karing TUN mode. Keep Karing system proxy ON.",
		}},
	}
	openvpn := ownershipStatus{
		routeFindings: []events.ConfigFinding{{
			Level:      routediag.LevelWarn,
			Field:      "routes.default",
			Message:    `default route is currently owned by "OpenVPN TAP-Windows6", not the configured sing-box TUN`,
			Suggestion: "disable full-tunnel mode in the competing client",
		}},
	}

	o.emitRouteOwnershipFindings(karing, state)
	<-bus.Events
	o.emitRouteOwnershipFindings(openvpn, state)
	first := <-bus.Events
	second := <-bus.Events

	if first.RuntimeAlert.Level != routediag.LevelWarn || first.RuntimeAlert.Field != "routes.default" || first.RuntimeAlert.Client != "" {
		t.Fatalf("expected new OpenVPN route alert first, got %#v", first.RuntimeAlert)
	}
	if second.RuntimeAlert.Level != 0 || second.RuntimeAlert.Field != "routes.default" || second.RuntimeAlert.Client != "karing" {
		t.Fatalf("expected Karing route clear second, got %#v", second.RuntimeAlert)
	}
}

func TestEmitAlertOnlyOwnershipFindingsCreatesClientRuntimeAlert(t *testing.T) {
	bus := events.NewBus()
	o := New(ownershipKaringConfig(), bus, events.NewCommands(), zerolog.Nop())
	state := newOwnershipMonitorState()
	status := ownershipStatus{
		alertOnlyFindings: []events.ConfigFinding{{
			Level:      routediag.LevelWarn,
			Field:      "clients.karing.kind",
			Client:     "karing",
			Message:    `karing: proxy client with active TUN adapter "Karing TUN Network Adapter"`,
			Suggestion: "Turn off Karing TUN mode. Keep Karing system proxy ON.",
		}},
	}

	o.emitAlertOnlyOwnershipFindings(status, state)
	select {
	case ev := <-bus.Events:
		t.Fatalf("first alert-only sample should be debounced, got %#v", ev)
	default:
	}

	o.emitAlertOnlyOwnershipFindings(status, state)
	ev := <-bus.Events
	if ev.Kind != events.RuntimeAlert {
		t.Fatalf("event kind = %s, want runtime alert", ev.Kind)
	}
	if ev.RuntimeAlert.Client != "karing" || ev.RuntimeAlert.Field != "clients.karing.kind" {
		t.Fatalf("runtime alert not targeted at karing: %#v", ev.RuntimeAlert)
	}
	if !strings.Contains(ev.RuntimeAlert.Suggestion, "Turn off Karing TUN mode") {
		t.Fatalf("runtime alert missing proxy TUN suggestion: %#v", ev.RuntimeAlert)
	}

	o.emitAlertOnlyOwnershipFindings(status, state)
	select {
	case ev := <-bus.Events:
		t.Fatalf("duplicate alert should be suppressed, got %#v", ev)
	default:
	}
}

func TestEmitAlertOnlyOwnershipFindingsMarksProxyTransitionWindow(t *testing.T) {
	bus := events.NewBus()
	o := New(ownershipMixedKaringConfig(), bus, events.NewCommands(), zerolog.Nop())
	state := newOwnershipMonitorState()
	status := ownershipStatus{
		alertOnlyFindings: []events.ConfigFinding{{
			Level:      routediag.LevelWarn,
			Field:      "clients.karing.kind",
			Client:     "karing",
			Message:    `karing: proxy client with active TUN adapter "Karing TUN Network Adapter"`,
			Suggestion: "Выключите TUN в Karing: Settings -> TUN -> Off.",
		}},
	}

	o.emitAlertOnlyOwnershipFindingsForProfile(status, state, "default")

	if !o.proxyTransitions.active("karing", time.Now()) {
		t.Fatal("alert-only ownership warning should open Karing proxy transition window")
	}
	select {
	case ev := <-bus.Events:
		t.Fatalf("first debounced sample should not emit runtime alert, got %#v", ev)
	default:
	}
}

func TestEmitAlertOnlyOwnershipFindingsMarksOnlyMatchedDNSOwnerProxy(t *testing.T) {
	bus := events.NewBus()
	cfg := ownershipMixedKaringConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["default"] = []string{"karing", "v2rayn", "openvpn"}
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())
	state := newOwnershipMonitorState()
	status := ownershipStatus{
		alertOnlyFindings: []events.ConfigFinding{{
			Level:      routediag.LevelWarn,
			Field:      "dns.owner",
			Message:    `DNS servers are also bound on VPN-like interface "Karing TUN Network Adapter"`,
			Suggestion: "verify DNS requests are intended to leave through sing-box",
		}},
	}

	o.emitAlertOnlyOwnershipFindingsForProfile(status, state, "default")

	now := time.Now()
	if !o.proxyTransitions.active("karing", now) {
		t.Fatal("DNS owner warning should open Karing proxy transition window")
	}
	if o.proxyTransitions.active("v2rayn", now) {
		t.Fatal("DNS owner warning for Karing should not hide v2rayN proxy failures")
	}
}

func TestEmitAlertOnlyOwnershipFindingsClearsDebounceWhenWarningClears(t *testing.T) {
	bus := events.NewBus()
	o := New(ownershipKaringConfig(), bus, events.NewCommands(), zerolog.Nop())
	state := newOwnershipMonitorState()
	status := ownershipStatus{
		alertOnlyFindings: []events.ConfigFinding{{
			Level:      routediag.LevelWarn,
			Field:      "clients.karing.kind",
			Client:     "karing",
			Message:    `karing: proxy client with active TUN adapter "Karing TUN Network Adapter"`,
			Suggestion: "Выключите TUN в Karing: Settings -> TUN -> Off.",
		}},
	}

	o.emitAlertOnlyOwnershipFindings(status, state)
	o.emitAlertOnlyOwnershipFindings(ownershipStatus{}, state)
	o.emitAlertOnlyOwnershipFindings(status, state)

	select {
	case ev := <-bus.Events:
		t.Fatalf("warning cleared during debounce should not emit action, got %#v", ev)
	default:
	}
}

func TestEmitAlertOnlyOwnershipFindingsDeduplicatesSameKeyPerSample(t *testing.T) {
	bus := events.NewBus()
	o := New(ownershipMixedKaringConfig(), bus, events.NewCommands(), zerolog.Nop())
	state := newOwnershipMonitorState()
	status := ownershipStatus{
		alertOnlyFindings: []events.ConfigFinding{
			{
				Level:      routediag.LevelWarn,
				Field:      "dns.owner",
				Message:    `DNS servers are also bound on VPN-like interface "Karing TUN Network Adapter"`,
				Suggestion: "verify DNS requests are intended to leave through sing-box",
			},
			{
				Level:      routediag.LevelWarn,
				Field:      "dns.owner",
				Message:    `DNS servers are also bound on VPN-like interface "OpenVPN TAP-Windows6"`,
				Suggestion: "verify DNS requests are intended to leave through sing-box",
			},
		},
	}

	o.emitAlertOnlyOwnershipFindings(status, state)

	select {
	case ev := <-bus.Events:
		t.Fatalf("duplicate keys inside one sample should count as one debounced sample, got %#v", ev)
	default:
	}
}

func TestEmitAlertOnlyOwnershipFindingsClearsActiveAlertWhenWarningDisappears(t *testing.T) {
	bus := events.NewBus()
	o := New(ownershipMixedKaringConfig(), bus, events.NewCommands(), zerolog.Nop())
	state := newOwnershipMonitorState()
	status := ownershipStatus{
		alertOnlyFindings: []events.ConfigFinding{{
			Level:      routediag.LevelWarn,
			Field:      "clients.karing.kind",
			Client:     "karing",
			Message:    `karing: proxy client with active TUN adapter "Karing TUN Network Adapter"`,
			Suggestion: "Выключите TUN в Karing: Settings -> TUN -> Off.",
		}},
	}

	o.emitAlertOnlyOwnershipFindings(status, state)
	o.emitAlertOnlyOwnershipFindings(status, state)
	<-bus.Events
	o.emitAlertOnlyOwnershipFindings(ownershipStatus{}, state)
	ev := <-bus.Events

	if ev.Kind != events.RuntimeAlert {
		t.Fatalf("event kind = %s, want runtime alert clear", ev.Kind)
	}
	if ev.RuntimeAlert.Level != 0 || ev.RuntimeAlert.Field != "clients.karing.kind" || ev.RuntimeAlert.Client != "karing" {
		t.Fatalf("unexpected alert-only clear: %#v", ev.RuntimeAlert)
	}
}

func TestOwnershipMonitorStateAllowsRouteAlertAfterClear(t *testing.T) {
	state := newOwnershipMonitorState()
	f := events.ConfigFinding{Field: "routes.default", Message: "OpenVPN owns default route"}
	if !state.markRoute(f) {
		t.Fatal("first route alert should be emitted")
	}
	if state.markRoute(f) {
		t.Fatal("duplicate route alert should be suppressed")
	}
	state.clearRoute()
	if !state.markRoute(f) {
		t.Fatal("route alert should be emitted again after clear")
	}
}

func ownershipKaringConfig() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: "VPN Pilot (sing-box-tun)",
		},
		Clients: map[string]config.ClientSpec{
			"karing": {
				RunBy: config.RunByUser,
				Type:  config.TypeProxy,
				Kind:  config.KindKaring,
				Port:  3067,
			},
		},
		Profiles:       map[string][]string{"default": []string{"karing"}},
		DefaultProfile: "default",
	}
}

func ownershipMixedKaringConfig() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: "VPN Pilot (sing-box-tun)",
		},
		Clients: map[string]config.ClientSpec{
			"karing": {
				RunBy: config.RunByUser,
				Type:  config.TypeProxy,
				Kind:  config.KindKaring,
				Port:  3067,
			},
			"openvpn": {
				RunBy:   config.RunByUser,
				Type:    config.TypeTunnel,
				Kind:    config.KindOpenVPN,
				Adapter: "OpenVPN TAP-Windows6",
			},
		},
		Profiles:       map[string][]string{"default": []string{"karing", "openvpn"}},
		DefaultProfile: "default",
	}
}

func ownershipTestConfig() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: "VPN Pilot (sing-box-tun)",
		},
		Clients: map[string]config.ClientSpec{
			"openvpn": {
				RunBy:   config.RunByUser,
				Type:    config.TypeTunnel,
				Kind:    config.KindOpenVPN,
				Adapter: "OpenVPN TAP-Windows6",
			},
		},
		Profiles:       map[string][]string{"default": []string{"openvpn"}},
		DefaultProfile: "default",
	}
}

func stubOwnershipSnapshot(snap routediag.Snapshot) func() {
	prev := liveOwnershipSnapshot
	liveOwnershipSnapshot = func(context.Context, time.Duration) (routediag.Snapshot, error) {
		return snap, nil
	}
	return func() { liveOwnershipSnapshot = prev }
}

// TestOwnershipMonitorLoopUsesUpdatedProfileAfterChannelPush is the B63
// regression: without an update channel, startOwnershipMonitorLoop captured
// the initial profile in a closure, so after CmdSwitchProfile the monitor
// kept enriching findings against the old profile's client list (mis-targeted
// proxyTransitions.mark distorted port-degradation suppression). The loop
// must now read the latest profile pushed through its update channel on
// every tick.
func TestOwnershipMonitorLoopUsesUpdatedProfileAfterChannelPush(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: "VPN Pilot (sing-box-tun)",
		},
		Clients: map[string]config.ClientSpec{
			"karing": {
				RunBy: config.RunByUser,
				Type:  config.TypeProxy,
				Kind:  config.KindKaring,
				Port:  3067,
			},
			"v2rayn": {
				RunBy: config.RunByUser,
				Type:  config.TypeProxy,
				Kind:  config.KindV2rayN,
				Port:  10808,
			},
		},
		Profiles: map[string][]string{
			"p1": {"karing"},
			"p2": {"v2rayn"},
		},
		DefaultProfile: "p1",
	}
	bus := events.NewBus()
	// Drain logs so logger.Forward never blocks.
	go func() {
		for range bus.Logs {
		}
	}()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())

	// Snapshot references "v2rayN TUN" as the DNS owner. Only the v2rayn client
	// in cfg.Clients matches that text needle — but enrichment narrows to the
	// *active profile's* proxy clients. So profile "p1" (karing-only) must not
	// match; profile "p2" (v2rayn-only) must match.
	restore := stubOwnershipSnapshot(routediag.Snapshot{
		DefaultRoutes: []routediag.Route{{
			DestinationPrefix: "0.0.0.0/0",
			InterfaceAlias:    "VPN Pilot (sing-box-tun)",
		}},
		DNS: []routediag.DNSInterface{{
			InterfaceAlias:  "v2rayN TUN",
			ServerAddresses: []string{"10.10.0.2"},
		}},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Kind: discover.KindWinTun, Up: true},
			{Name: "v2rayN TUN", Kind: discover.KindWinTun, Up: true},
		},
	})
	defer restore()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	updates := o.startOwnershipMonitorLoop(ctx, "p1")
	if updates == nil {
		t.Fatal("startOwnershipMonitorLoop must return a profile-update channel")
	}

	// Push the profile switch BEFORE the first 10s tick can fire — otherwise the
	// monitor would run once under "p1" and we'd have to wait for the next tick.
	updates <- "p2"

	// Drain RuntimeAlert events in the background so the bus never blocks.
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-bus.Events:
			}
		}
	}()

	// Wait up to one tick + slack for the monitor to call enrichment under p2.
	// proxyTransitions.mark(v2rayn) inside emitAlertOnlyOwnershipFindingsForProfile
	// only fires when v2rayn is in the active profile's proxy-client list.
	deadline := time.Now().Add(ownershipCheckInterval + 2*time.Second)
	for time.Now().Before(deadline) {
		if o.proxyTransitions.active("v2rayn", time.Now()) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !o.proxyTransitions.active("v2rayn", time.Now()) {
		t.Fatal("ownership monitor should enrich the dns.owner finding against the updated profile p2 (v2rayn) after the profile-update push")
	}
	if o.proxyTransitions.active("karing", time.Now()) {
		t.Fatal("karing is not in profile p2 — the monitor must not mark karing's proxy transition window")
	}
}
