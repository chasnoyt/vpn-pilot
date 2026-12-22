package routingmaster

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/config"
)

func testKey(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEsc}
	}
	r := []rune(s)
	return tea.KeyPressMsg{Code: r[0], Text: s}
}

func routingMasterTestCfg() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
		Clients: map[string]config.ClientSpec{
			"corp":  {RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "Corp VPN"},
			"proxy": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10808},
		},
		Profiles:       map[string][]string{"work": {"corp", "proxy"}},
		DefaultProfile: "work",
		AccessGroups: map[string]config.AccessGroup{
			"old": {Via: "corp", Default: true, Domains: []string{"old.example.com"}},
		},
		Routing: config.Routing{
			Default: "direct",
			Rules: []config.RouteRule{{
				Match:    config.RouteMatch{DomainSuffix: []string{"exact.example.com"}},
				Outbound: "direct",
			}},
		},
		DNS: config.DNS{Servers: []config.DNSServer{{Tag: "local", Address: "1.1.1.1"}}},
	}
}

func routingMasterSnapshot() Snapshot {
	return Snapshot{
		ActiveProfile: "work",
		Clients: []Client{
			{Name: "corp", RunBy: config.RunByUser, Type: config.TypeTunnel, Source: "adapter: Corp VPN", State: "up"},
			{Name: "proxy", RunBy: config.RunByUser, Type: config.TypeProxy, Source: "port 10808", State: "down", Risky: true},
		},
		Discovered: []DiscoveredClient{{Name: "OpenVPN", Type: config.TypeTunnel, Status: "present", Signals: []string{"adapter OpenVPN up"}}},
		Proposals: []Proposal{{
			Name: "corporate",
			Group: config.AccessGroup{
				Via:     "corp",
				Domains: []string{"corp.example.com"},
				IPCidrs: []string{"10.0.0.0/8"},
				DNS:     config.AccessGroupDNS{Servers: []string{"10.1.1.1"}},
			},
			Source: "vpn profile hints",
		}},
	}
}

func TestLaunchRendersDiscoveryBeforeChoices(t *testing.T) {
	m := New(routingMasterTestCfg(), "config.yaml", routingMasterSnapshot(), func(*config.Config, string) (string, error) {
		t.Fatal("save should not be called")
		return "", nil
	})
	out := m.RenderString()
	for _, want := range []string{"Active profile clients", "corp", "Detected but not configured", "OpenVPN", "Proposed routing groups", "corporate"} {
		if !strings.Contains(out, want) {
			t.Fatalf("render should contain %q, got:\n%s", want, out)
		}
	}
}

func TestLaunchRendersPreRoutingWarningsButStaysAvailable(t *testing.T) {
	snap := routingMasterSnapshot()
	snap.PreRoutingWarnings = []string{"OpenVPN remote 203.0.113.35 lacks direct bootstrap rule"}
	m := New(routingMasterTestCfg(), "config.yaml", snap, func(*config.Config, string) (string, error) {
		t.Fatal("save should not be called")
		return "", nil
	})
	out := m.RenderString()
	if !strings.Contains(out, "Pre-routing readiness") || !strings.Contains(out, "203.0.113.35") {
		t.Fatalf("render should contain pre-routing warning, got:\n%s", out)
	}
	_, _ = m.Update(testKey("enter"))
	if m.step != stepDefault {
		t.Fatalf("pre-routing warning must not block Routing Master, step=%v", m.step)
	}
}

func TestSaveDefaultClearsAccessGroupDefaultsAndWritesBackup(t *testing.T) {
	cfg := routingMasterTestCfg()
	var saved bool
	m := New(cfg, "config.yaml", routingMasterSnapshot(), func(got *config.Config, path string) (string, error) {
		saved = true
		if path != "config.yaml" {
			t.Fatalf("path = %q", path)
		}
		return "config.yaml.bak.test", nil
	})
	_, _ = m.Update(testKey("enter")) // discovery -> default
	_, _ = m.Update(testKey("down"))  // block
	_, _ = m.Update(testKey("down"))  // via:corp
	_, _ = m.Update(testKey("enter")) // groups
	_, _ = m.Update(testKey("n"))     // review
	_, cmd := m.Update(testKey("s"))
	if cmd == nil {
		t.Fatal("save should return DoneMsg command")
	}
	done := cmd().(DoneMsg)
	if !done.Saved || !done.ReloadRequested || done.BackupPath == "" {
		t.Fatalf("DoneMsg = %+v", done)
	}
	if !saved {
		t.Fatal("saveFn was not called")
	}
	if cfg.Routing.Default != "via:corp" {
		t.Fatalf("Routing.Default = %q, want via:corp", cfg.Routing.Default)
	}
	if cfg.AccessGroups["old"].Default {
		t.Fatal("access_groups.*.default should be cleared when default route is set")
	}
}

func TestProposalSavePreservesUnrelatedConfig(t *testing.T) {
	cfg := routingMasterTestCfg()
	wantRules := append([]config.RouteRule(nil), cfg.Routing.Rules...)
	wantDNS := cfg.DNS
	wantClients := make(map[string]config.ClientSpec, len(cfg.Clients))
	for name, spec := range cfg.Clients {
		wantClients[name] = spec
	}
	m := New(cfg, "config.yaml", routingMasterSnapshot(), func(*config.Config, string) (string, error) {
		return "backup", nil
	})
	_, _ = m.Update(testKey("p")) // apply first proposal, go to groups
	_, _ = m.Update(testKey("n")) // review
	_, cmd := m.Update(testKey("s"))
	if cmd == nil {
		t.Fatal("save should return DoneMsg command")
	}
	_ = cmd()
	if _, ok := cfg.AccessGroups["corporate"]; !ok {
		t.Fatal("proposal access group was not saved")
	}
	if !reflect.DeepEqual(cfg.Routing.Rules, wantRules) {
		t.Fatalf("routing.rules changed: %+v", cfg.Routing.Rules)
	}
	if !reflect.DeepEqual(cfg.DNS, wantDNS) {
		t.Fatalf("dns changed: %+v", cfg.DNS)
	}
	if !reflect.DeepEqual(cfg.Clients, wantClients) {
		t.Fatalf("clients changed: %+v", cfg.Clients)
	}
}

// TestSaveRollsBackOnSaveFnError covers B64: m.cfg is a pointer shared with
// orchestrator/UI; if saveFn fails (disk full / perms), the in-memory mutation
// must be rolled back so the next CmdReloadProfile does not feed sbgen unsaved
// edits.
func TestSaveRollsBackOnSaveFnError(t *testing.T) {
	cfg := routingMasterTestCfg()
	// Capture the pre-save state of the two fields save() mutates.
	wantDefault := cfg.Routing.Default
	wantGroups := make(map[string]config.AccessGroup, len(cfg.AccessGroups))
	for name, g := range cfg.AccessGroups {
		wantGroups[name] = g
	}

	var saveCalls int
	m := New(cfg, "config.yaml", routingMasterSnapshot(), func(*config.Config, string) (string, error) {
		saveCalls++
		return "", errors.New("disk full")
	})

	_, _ = m.Update(testKey("enter")) // discovery -> default
	_, _ = m.Update(testKey("down"))  // direct -> block
	_, _ = m.Update(testKey("down"))  // block -> via:corp
	_, _ = m.Update(testKey("enter")) // default -> groups
	_, _ = m.Update(testKey("n"))     // groups -> review
	_, cmd := m.Update(testKey("s"))  // save -> error path

	if cmd != nil {
		t.Fatalf("save error must NOT produce DoneMsg cmd, got %T", cmd)
	}
	if saveCalls != 1 {
		t.Fatalf("saveFn called %d times, want 1", saveCalls)
	}
	if m.err == "" || !strings.Contains(m.err, "disk full") {
		t.Fatalf("m.err = %q, want it to surface saveFn error", m.err)
	}
	if cfg.Routing.Default != wantDefault {
		t.Fatalf("Routing.Default = %q after failed save, want %q (rollback failed)",
			cfg.Routing.Default, wantDefault)
	}
	if !reflect.DeepEqual(cfg.AccessGroups, wantGroups) {
		t.Fatalf("AccessGroups mutated after failed save:\n got=%+v\nwant=%+v",
			cfg.AccessGroups, wantGroups)
	}
}

// TestSaveAppliesMutationsOnSuccess is the regression net for the rollback fix:
// if a future refactor accidentally rolls back on the SUCCESS path too, this
// test catches it.
func TestSaveAppliesMutationsOnSuccess(t *testing.T) {
	cfg := routingMasterTestCfg()
	preDefault := cfg.Routing.Default
	m := New(cfg, "config.yaml", routingMasterSnapshot(), func(*config.Config, string) (string, error) {
		return "config.yaml.bak.test", nil
	})

	_, _ = m.Update(testKey("enter")) // discovery -> default
	_, _ = m.Update(testKey("down"))  // direct -> block
	_, _ = m.Update(testKey("down"))  // block -> via:corp
	_, _ = m.Update(testKey("enter")) // default -> groups
	_, _ = m.Update(testKey("n"))     // groups -> review
	_, cmd := m.Update(testKey("s"))  // save -> success path
	if cmd == nil {
		t.Fatal("successful save should return DoneMsg cmd")
	}
	done := cmd().(DoneMsg)
	if !done.Saved {
		t.Fatalf("DoneMsg.Saved = false, want true")
	}
	if cfg.Routing.Default == preDefault {
		t.Fatalf("Routing.Default still %q after successful save — mutation lost", preDefault)
	}
	if cfg.Routing.Default != "via:corp" {
		t.Fatalf("Routing.Default = %q, want via:corp", cfg.Routing.Default)
	}
	if cfg.AccessGroups["old"].Default {
		t.Fatal("access_groups.*.default should be cleared on successful save")
	}
}

func TestManualModeReadOnly(t *testing.T) {
	cfg := routingMasterTestCfg()
	cfg.SingBox.ConfigMode = config.SingBoxConfigModeManual
	var saved bool
	m := New(cfg, "config.yaml", routingMasterSnapshot(), func(*config.Config, string) (string, error) {
		saved = true
		return "", nil
	})
	out := m.RenderString()
	if !strings.Contains(out, "Manual mode is read-only") {
		t.Fatalf("manual render missing guidance:\n%s", out)
	}
	_, cmd := m.Update(testKey("s"))
	if cmd != nil || saved {
		t.Fatal("manual mode must not save")
	}
}
