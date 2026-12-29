package ui

import (
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

func TestRenderTabBarKeepsAllTabsVisible(t *testing.T) {
	compact := []string{"1 Dash", "2 Trace", "3 Routes", "4 Control", "5 Conns", "6 Lenses", "7 Proxy"}
	full := []string{"1 Dashboard", "2 Diagnose", "3 Edit routes", "4 Control", "5 Connections", "6 Lenses", "7 System proxy"}

	for _, tab := range []dashboardTab{tabDashboard, tabSysProxy} {
		m := model{activeTab: tab}
		for _, tc := range []struct {
			width  int
			labels []string
		}{
			{60, compact},
			{80, compact},
			{116, full},
		} {
			got := ansi.Strip(m.renderTabBar(tc.width))
			for _, label := range tc.labels {
				if !strings.Contains(got, label) {
					t.Errorf("tab %d at width %d: missing %q in %q", tab, tc.width, label, got)
				}
			}
			if width := ansi.StringWidth(got); width != tc.width {
				t.Errorf("tab %d width = %d, want %d", tab, width, tc.width)
			}
		}
	}
}

// TestRoutingTopStrip verifies the one-liner that replaces the old
// Routing policy block in Diagnose: it must surface config_mode, TUN
// name, default outbound and runtime label so the user sees the same
// summary in 1 line that previously took 9.
func TestRoutingTopStrip_AutoMode(t *testing.T) {
	m := model{
		cfg: &config.Config{
			SingBox: config.SingBox{
				ConfigMode:   config.SingBoxConfigModeAuto,
				TUNInterface: "VPN Pilot (sing-box-tun)",
			},
			Routing: config.Routing{Default: "via:karing"},
		},
	}
	got := m.renderRoutingTopStrip(160)
	for _, want := range []string{"auto", "TUN: VPN Pilot (sing-box-tun)", "default → karing"} {
		if !strings.Contains(got, want) {
			t.Errorf("top strip = %q, missing %q", got, want)
		}
	}
}

func TestRoutingTopStrip_ManualHidesTUN(t *testing.T) {
	m := model{
		cfg: &config.Config{
			SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeManual, TUNInterface: "VPN Pilot"},
			Routing: config.Routing{Default: "via:karing"},
		},
	}
	got := m.renderRoutingTopStrip(160)
	if strings.Contains(got, "VPN Pilot") {
		t.Errorf("manual mode should not advertise a TUN name (supervisor doesn't own it): %q", got)
	}
	if !strings.Contains(got, "manual") {
		t.Errorf("manual mode should be visible in strip: %q", got)
	}
}

func TestRoutingTopStrip_NilConfig(t *testing.T) {
	m := model{}
	got := m.renderRoutingTopStrip(120)
	if !strings.Contains(got, "config snapshot unavailable") {
		t.Errorf("nil cfg should yield placeholder: %q", got)
	}
}

func TestRenderOverridesBox_HiddenWhenEmpty(t *testing.T) {
	m := model{cfg: &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
	}}
	if got := m.renderOverridesBox(120); got != "" {
		t.Errorf("empty overrides should return \"\", got %q", got)
	}
}

func TestRenderOverridesBox_HiddenInManualMode(t *testing.T) {
	m := model{cfg: &config.Config{
		SingBox: config.SingBox{
			ConfigMode: config.SingBoxConfigModeManual,
			Overrides:  config.Overrides{ExtraInbounds: []map[string]any{{"x": 1}}},
		},
	}}
	if got := m.renderOverridesBox(120); got != "" {
		t.Errorf("manual mode should hide overrides regardless of contents, got %q", got)
	}
}

func TestRenderOverridesBox_VisibleWhenPopulated(t *testing.T) {
	m := model{cfg: &config.Config{
		SingBox: config.SingBox{
			ConfigMode: config.SingBoxConfigModeAuto,
			Overrides:  config.Overrides{ExtraOutbounds: []map[string]any{{"type": "direct", "tag": "extra"}}},
		},
	}}
	got := m.renderOverridesBox(120)
	if got == "" {
		t.Fatal("non-empty overrides should render")
	}
	if !strings.Contains(got, "extra_outbounds") {
		t.Errorf("rendered overrides should list the populated area: %s", got)
	}
}

func TestRenderProbeSnapshot_HiddenWhenDisabledAndEmpty(t *testing.T) {
	m := model{cfg: &config.Config{Probes: config.Probes{Enabled: false}}}
	if got := m.renderProbeSnapshot(120); got != "" {
		t.Errorf("probes disabled + no findings should return \"\": %q", got)
	}
}

func TestRenderProbeSnapshot_VisibleWithFindings(t *testing.T) {
	m := model{
		cfg: &config.Config{Probes: config.Probes{Enabled: false}},
		probeFindings: []events.ConfigFinding{
			{Level: cfgLevelWarn, Field: "probes.x", Message: "probe failed"},
		},
	}
	got := m.renderProbeSnapshot(120)
	if got == "" {
		t.Fatal("findings should force the panel even when probes disabled")
	}
	if !strings.Contains(got, "probe failed") {
		t.Errorf("rendered probe snapshot missing finding: %s", got)
	}
}

func TestRenderRoutingLayers_RenamedTitle(t *testing.T) {
	m := model{cfg: &config.Config{}}
	got := m.renderRoutingLayers(120)
	if !strings.Contains(got, "Configuration overview") {
		t.Errorf("layer panel should use renamed title, got: %s", got)
	}
	if strings.Contains(got, "View layers") {
		t.Errorf("legacy 'View layers' title should be gone: %s", got)
	}
}
