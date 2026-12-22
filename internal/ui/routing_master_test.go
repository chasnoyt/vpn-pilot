package ui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/routingmaster"
)

func modelWithRoutingMasterDeps(t *testing.T, cmdCh chan events.Command) model {
	t.Helper()
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), cmdCh)
	m.cfg = &config.Config{
		SingBox: config.SingBox{
			ConfigMode:    config.SingBoxConfigModeAuto,
			Path:          "C:/singbox/sing-box.exe",
			EffectivePath: "sing-box.effective.json",
			TUNInterface:  "VPN Pilot (sing-box-tun)",
		},
		Clients: map[string]config.ClientSpec{
			"ac-corp": {RunBy: config.RunByUser, Type: config.TypeTunnel, Kind: config.KindCisco, Adapter: "Cisco AnyConnect"},
		},
		Profiles:       map[string][]string{"corp": {"ac-corp"}},
		DefaultProfile: "corp",
	}
	m.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	m.systemScanBusy = false
	return m
}

func TestModel_RoutingMasterHotkeysOpenAndTriggerDiscovery(t *testing.T) {
	prev := probeSystemClientsFn
	var probes int
	probeSystemClientsFn = func() systemClientDiscoverySnapshot {
		probes++
		return systemClientDiscoverySnapshot{}
	}
	t.Cleanup(func() { probeSystemClientsFn = prev })

	for _, key := range []string{"r", "m"} {
		cmdCh := make(chan events.Command, 4)
		m := modelWithRoutingMasterDeps(t, cmdCh)
		updated, cmd := m.Update(keyMsgFor(key))
		m = updated.(model)
		if m.routingMaster == nil {
			t.Fatalf("[%s] should open Routing Setup Master", key)
		}
		if cmd == nil {
			t.Fatalf("[%s] should start discovery refresh", key)
		}
		msg := cmd()
		if _, ok := msg.(systemClientsMsg); !ok {
			t.Fatalf("discovery cmd returned %T, want systemClientsMsg", msg)
		}
		if probes == 0 {
			t.Fatal("routing master launch did not call probeSystemClientsFn")
		}
	}
}

func TestModel_RoutingMasterHotkeysWorkOnAllTabs(t *testing.T) {
	prev := probeSystemClientsFn
	probeSystemClientsFn = func() systemClientDiscoverySnapshot { return systemClientDiscoverySnapshot{} }
	t.Cleanup(func() { probeSystemClientsFn = prev })

	for _, tab := range []dashboardTab{tabDashboard, tabRouting, tabConflicts, tabControl, tabConnections} {
		for _, key := range []string{"r", "m"} {
			m := modelWithRoutingMasterDeps(t, make(chan events.Command, 4))
			m.activeTab = tab
			updated, _ := m.Update(keyMsgFor(key))
			m = updated.(model)
			if m.routingMaster == nil {
				t.Fatalf("key %q on tab %v should open Routing Setup Master", key, tab)
			}
		}
	}
}

func TestModel_RestartOwnerHotkeyWorksOnAllTabs(t *testing.T) {
	for _, tab := range []dashboardTab{tabDashboard, tabRouting, tabConflicts, tabControl, tabConnections} {
		cmdCh := make(chan events.Command, 4)
		m := modelWithRoutingMasterDeps(t, cmdCh)
		m.activeTab = tab
		_, _ = m.Update(keyMsgFor("o"))
		select {
		case cmd := <-cmdCh:
			if _, ok := cmd.(events.CmdRestart); !ok {
				t.Fatalf("tab %v got %T, want CmdRestart", tab, cmd)
			}
		default:
			t.Fatalf("tab %v did not emit CmdRestart on [o]", tab)
		}
	}
}

func TestModel_RoutingMasterRendersDiscoverySnapshot(t *testing.T) {
	m := modelWithRoutingMasterDeps(t, make(chan events.Command, 4))
	m.clientState["ac-corp"] = clientState{kind: events.Exited, at: time.Now()}
	m = sendKey(m, keyMsgFor("r"))
	if m.routingMaster == nil {
		t.Fatal("routing master should be open")
	}
	out := m.renderString()
	for _, want := range []string{"Routing Setup Master", "ac-corp", "risky"} {
		if !strings.Contains(out, want) {
			t.Fatalf("render should contain %q, got:\n%s", want, out)
		}
	}
}

func TestModel_RoutingMasterShowsPreRoutingWarningButDoesNotBlock(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := modelWithRoutingMasterDeps(t, cmdCh)
	m.configFindings = []events.ConfigFinding{{
		Level:   cfgLevelWarn,
		Field:   "routing.preflight.openvpn_bootstrap",
		Client:  "ac-corp",
		Message: "OpenVPN remote 203.0.113.35 lacks direct bootstrap rule",
	}}
	m = sendKey(m, keyMsgFor("r"))
	if m.routingMaster == nil {
		t.Fatal("routing master should be open")
	}
	out := m.renderString()
	if !strings.Contains(out, "Pre-routing readiness") || !strings.Contains(out, "203.0.113.35") {
		t.Fatalf("routing master should show pre-routing warning, got:\n%s", out)
	}
	m = sendKey(m, keyMsgFor("enter"))
	if out := m.renderString(); !strings.Contains(out, "Default Route") {
		t.Fatalf("pre-routing warning should not block navigation, got:\n%s", out)
	}
}

func TestModel_StabilizingDoesNotBlockRoutingMasterOrRestart(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := modelWithRoutingMasterDeps(t, cmdCh)
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		At:   time.Now(),
		RuntimeAlert: events.ConfigFinding{
			Level:   cfgLevelWarn,
			Field:   "routes.default",
			Message: "default route owner changed",
		},
	})
	updated, _ := m.Update(keyMsgFor("r"))
	m = updated.(model)
	if m.routingMaster == nil {
		t.Fatal("stabilizing state must not block Routing Setup Master")
	}
	m.routingMaster = nil
	_, _ = m.Update(keyMsgFor("o"))
	select {
	case cmd := <-cmdCh:
		if _, ok := cmd.(events.CmdRestart); !ok {
			t.Fatalf("got %T, want CmdRestart", cmd)
		}
	default:
		t.Fatal("stabilizing state must not block restart command")
	}
}

func TestModel_RoutingMasterDoneEmitsReloadProfile(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := modelWithRoutingMasterDeps(t, cmdCh)
	m = sendKey(m, keyMsgFor("r"))
	if m.routingMaster == nil {
		t.Fatal("routing master should be open")
	}
	updated, _ := m.Update(routingmaster.DoneMsg{Saved: true, ReloadRequested: true, BackupPath: "config.yaml.bak.test"})
	m = updated.(model)
	if m.routingMaster != nil {
		t.Fatal("DoneMsg should close routing master")
	}
	select {
	case cmd := <-cmdCh:
		if _, ok := cmd.(events.CmdReloadProfile); !ok {
			t.Fatalf("got %T, want CmdReloadProfile", cmd)
		}
	default:
		t.Fatal("routing master save should emit CmdReloadProfile")
	}
}
