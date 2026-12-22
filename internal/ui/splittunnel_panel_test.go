package ui

import (
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/config"
)

func splitTunnelTestCfg() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
		Clients: map[string]config.ClientSpec{
			"corp":   {RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "Corp VPN"},
			"karing": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10808},
		},
		Routing: config.Routing{
			Rules: []config.RouteRule{
				{
					Match:    config.RouteMatch{DomainSuffix: []string{".corp.example.com"}},
					Outbound: "via:corp",
				},
				{
					Match:    config.RouteMatch{IPCidr: []string{"192.168.0.0/16"}},
					Outbound: "direct",
				},
			},
		},
		AccessGroups: map[string]config.AccessGroup{
			"work": {Via: "corp", Domains: []string{"work.example.com"}},
		},
	}
}

func splitTunnelKey(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEsc}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "left":
		return tea.KeyPressMsg{Code: tea.KeyLeft}
	case "right":
		return tea.KeyPressMsg{Code: tea.KeyRight}
	}
	r := []rune(s)
	return tea.KeyPressMsg{Code: r[0], Text: s}
}

func TestSplitTunnel_CollectsExistingRulesAndGroups(t *testing.T) {
	m := newSplitTunnelModel(splitTunnelTestCfg(), "config.yaml", func(*config.Config, string) (string, error) {
		t.Fatal("save should not be called for read")
		return "", nil
	})
	if got, want := len(m.items), 3; got != want {
		t.Fatalf("items: got %d, want %d (2 rules + 1 group)", got, want)
	}
	if m.items[0].kind != splitItemRule || m.items[0].ruleIdx != 0 {
		t.Fatalf("first item: want rule#0, got %+v", m.items[0])
	}
	if !strings.Contains(m.items[0].matchDetail, ".corp.example.com") {
		t.Fatalf("first item match detail missing domain: %q", m.items[0].matchDetail)
	}
	if m.items[2].kind != splitItemAccessGroup || m.items[2].groupKey != "work" {
		t.Fatalf("group item: want kind=group key=work, got %+v", m.items[2])
	}
}

func TestSplitTunnel_OutboundOptionsLimitedToDefinedClients(t *testing.T) {
	m := newSplitTunnelModel(splitTunnelTestCfg(), "config.yaml", nil)
	want := []string{"direct", "block", "via:corp", "via:karing"}
	if got := m.outboundOptions; len(got) != len(want) {
		t.Fatalf("outbound options: got %v, want %v", got, want)
	}
	for i, w := range want {
		if m.outboundOptions[i] != w {
			t.Fatalf("outboundOptions[%d]: got %q, want %q", i, m.outboundOptions[i], w)
		}
	}
}

func TestSplitTunnel_CycleOutboundStaysInDefinedSet(t *testing.T) {
	m := newSplitTunnelModel(splitTunnelTestCfg(), "config.yaml", nil)
	// First item starts at via:corp; cycle forward 4 times to return to start.
	start := m.items[0].outbound
	for i := 0; i < len(m.outboundOptions); i++ {
		m.cycleOutbound(1)
		if !splitTunnelOptionExists(m.outboundOptions, m.items[0].outbound) {
			t.Fatalf("cycle %d landed on outbound %q outside defined set %v",
				i, m.items[0].outbound, m.outboundOptions)
		}
	}
	if m.items[0].outbound != start {
		t.Fatalf("full cycle should return to start %q, got %q", start, m.items[0].outbound)
	}
}

func TestSplitTunnel_SetOutboundRejectsUndefined(t *testing.T) {
	m := newSplitTunnelModel(splitTunnelTestCfg(), "config.yaml", nil)
	before := m.items[0].outbound
	m.setOutbound("via:nonexistent")
	if m.items[0].outbound != before {
		t.Fatalf("setOutbound(undefined) must be a no-op; outbound changed %q -> %q",
			before, m.items[0].outbound)
	}
	m.setOutbound("block")
	if m.items[0].outbound != "block" {
		t.Fatalf("setOutbound(block) should apply; got %q", m.items[0].outbound)
	}
}

func TestSplitTunnel_SaveAppliesStagedOutbounds(t *testing.T) {
	cfg := splitTunnelTestCfg()
	called := false
	saveFn := func(c *config.Config, path string) (string, error) {
		called = true
		if path != "config.yaml" {
			t.Fatalf("save path: got %q, want config.yaml", path)
		}
		if c != cfg {
			t.Fatalf("save received different config pointer")
		}
		return "config.yaml.bak.test", nil
	}
	m := newSplitTunnelModel(cfg, "config.yaml", saveFn)
	// Flip rule#0 from via:corp to direct, and access group "work" from
	// corp to via:karing.
	m.cursor = 0
	m.setOutbound("direct")
	m.cursor = 2
	m.setOutbound("via:karing")
	cmd := m.save()
	if !called {
		t.Fatalf("saveFn was not called")
	}
	if cfg.Routing.Rules[0].Outbound != "direct" {
		t.Fatalf("rule#0 outbound: got %q, want direct", cfg.Routing.Rules[0].Outbound)
	}
	if g := cfg.AccessGroups["work"]; g.Via != "karing" {
		t.Fatalf("access_groups.work.via: got %q, want karing (bare name)", g.Via)
	}
	msg := splitTunnelDrainCmd(cmd)
	done, ok := msg.(splitTunnelDoneMsg)
	if !ok {
		t.Fatalf("save should emit splitTunnelDoneMsg, got %T", msg)
	}
	if !done.Saved {
		t.Fatalf("doneMsg.Saved should be true; got %+v", done)
	}
	if done.BackupPath != "config.yaml.bak.test" {
		t.Fatalf("doneMsg.BackupPath: got %q, want backup path", done.BackupPath)
	}
}

func TestSplitTunnel_SaveErrorKeepsModelOpen(t *testing.T) {
	cfg := splitTunnelTestCfg()
	saveFn := func(*config.Config, string) (string, error) {
		return "", errors.New("write failed")
	}
	m := newSplitTunnelModel(cfg, "config.yaml", saveFn)
	m.cursor = 0
	m.setOutbound("block")
	cmd := m.save()
	if cmd != nil {
		t.Fatalf("save() should return nil cmd on error; got %v", cmd)
	}
	if m.err == "" {
		t.Fatalf("save() should record error message on failure")
	}
}

func TestSplitTunnel_CancelLeavesCfgUntouched(t *testing.T) {
	cfg := splitTunnelTestCfg()
	originalRuleOutbound := cfg.Routing.Rules[0].Outbound
	originalGroupVia := cfg.AccessGroups["work"].Via
	m := newSplitTunnelModel(cfg, "config.yaml", func(*config.Config, string) (string, error) {
		t.Fatal("save must not be called on cancel")
		return "", nil
	})
	m.cursor = 0
	m.setOutbound("block")
	m.cursor = 2
	m.setOutbound("direct")
	cmd := m.handleKey(splitTunnelKey("esc"))
	msg := splitTunnelDrainCmd(cmd)
	done, ok := msg.(splitTunnelDoneMsg)
	if !ok || !done.Cancelled {
		t.Fatalf("esc should emit Cancelled DoneMsg, got %+v", msg)
	}
	if cfg.Routing.Rules[0].Outbound != originalRuleOutbound {
		t.Fatalf("cancel must not mutate rule outbound; got %q want %q",
			cfg.Routing.Rules[0].Outbound, originalRuleOutbound)
	}
	if cfg.AccessGroups["work"].Via != originalGroupVia {
		t.Fatalf("cancel must not mutate group via; got %q want %q",
			cfg.AccessGroups["work"].Via, originalGroupVia)
	}
}

func TestSplitTunnel_ManualModeRendersBannerInsteadOfList(t *testing.T) {
	cfg := splitTunnelTestCfg()
	cfg.SingBox.ConfigMode = config.SingBoxConfigModeManual
	m := newSplitTunnelModel(cfg, "config.yaml", nil)
	m.width, m.height = 120, 30
	out := m.RenderString()
	if !strings.Contains(out, "Manual mode") {
		t.Fatalf("manual mode banner missing; got:\n%s", out)
	}
}

func TestSplitTunnel_RendererMentionsMatchAndAvailableOutbounds(t *testing.T) {
	m := newSplitTunnelModel(splitTunnelTestCfg(), "config.yaml", nil)
	m.width, m.height = 140, 40
	out := m.RenderString()
	for _, want := range []string{
		".corp.example.com",
		"192.168.0.0/16",
		"group work",
		"via corp",
		"via karing",
		"direct",
		"block",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("render missing %q; got:\n%s", want, out)
		}
	}
}

func TestSplitTunnel_EmptyConfigRendersHint(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
	}
	m := newSplitTunnelModel(cfg, "config.yaml", nil)
	m.width, m.height = 120, 30
	out := m.RenderString()
	if !strings.Contains(out, "No routing.rules") {
		t.Fatalf("empty-state hint missing; got:\n%s", out)
	}
}

func splitTunnelOptionExists(opts []string, v string) bool {
	for _, o := range opts {
		if o == v {
			return true
		}
	}
	return false
}

func splitTunnelDrainCmd(cmd tea.Cmd) tea.Msg {
	if cmd == nil {
		return nil
	}
	return cmd()
}
