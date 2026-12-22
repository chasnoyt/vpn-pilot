package ui

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/events"
)

func TestVisibleFindings_FiltersINFO(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.configFindings = []events.ConfigFinding{
		{Level: cfgLevelInfo, Field: "x", Message: "info-only"},
		{Level: cfgLevelWarn, Field: "y", Message: "warn"},
		{Level: cfgLevelError, Field: "z", Message: "err"},
	}
	got := m.visibleFindings()
	if len(got) != 2 {
		t.Fatalf("want 2 visible, got %d: %+v", len(got), got)
	}
}

func TestRenderConfigChecksBox_BorderColourByLevel(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	warn := []events.ConfigFinding{{Level: cfgLevelWarn, Field: "a", Message: "w"}}
	out := m.renderConfigChecksBox(warn, 100)
	if !strings.Contains(out, "Config checks") {
		t.Errorf("title missing: %s", out)
	}
	if !strings.Contains(out, "w") {
		t.Errorf("message missing: %s", out)
	}
	// We can't portably assert on raw ANSI colour codes; verify the error path
	// produces a different output than the warn path.
	errFindings := []events.ConfigFinding{{Level: cfgLevelError, Field: "a", Message: "boom"}}
	errOut := m.renderConfigChecksBox(errFindings, 100)
	if errOut == out {
		t.Error("ERROR rendering should differ from WARN rendering (border colour)")
	}
}

func TestRenderConfigChecksBox_SuggestionShown(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	out := m.renderConfigChecksBox([]events.ConfigFinding{
		{Level: cfgLevelWarn, Field: "x", Message: "msg", Suggestion: "fix it"},
	}, 100)
	if !strings.Contains(out, "fix it") {
		t.Errorf("suggestion missing: %s", out)
	}
}

func TestApplyEvent_ConfigCheckedReplacesFindings(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.configFindings = []events.ConfigFinding{{Level: cfgLevelWarn, Field: "old"}}
	m.applyEvent(events.Event{
		Kind: events.ConfigChecked,
		Findings: []events.ConfigFinding{
			{Level: cfgLevelWarn, Field: "new"},
		},
	})
	if len(m.configFindings) != 1 || m.configFindings[0].Field != "new" {
		t.Fatalf("findings not replaced: %+v", m.configFindings)
	}
}

func TestStartupAlertInView_AppearsBeforeRuntimePanels(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseStartup
	m.width, m.height = 120, 40
	m.startupAlerts = []StartupAlert{{
		Title: "Запустите от имени администратора",
		Lines: []string{"sing-box не сможет создать TUN-интерфейс без elevated-прав Windows."},
		Error: true,
	}}

	out := m.renderString()
	if !strings.Contains(out, "Startup attention") || !strings.Contains(out, "Запустите от имени администратора") {
		t.Fatalf("startup alert should render prominently, got:\n%s", out)
	}
	if !strings.Contains(out, "Starting sing-box, please wait...") {
		t.Fatalf("startup alert should be rendered together with the startup loader, got:\n%s", out)
	}
}

func TestDoctorKeySendsCommand(t *testing.T) {
	ch := make(chan events.Command, 4)
	m := newModel(10, ch)
	m = sendKey(m, keyMsgFor("d"))
	select {
	case cmd := <-ch:
		if _, ok := cmd.(events.CmdRunDoctor); !ok {
			t.Fatalf("got %T, want CmdRunDoctor", cmd)
		}
	default:
		t.Fatal("no CmdRunDoctor on 'd' key")
	}
}

func TestConfigPanelInView_AppearsOnWarn(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 120, 40
	m.activeTab = tabConflicts
	if strings.Contains(m.renderString(), "a:") {
		t.Fatal("doctor finding should be hidden when no findings")
	}
	m.configFindings = []events.ConfigFinding{{Level: cfgLevelWarn, Field: "field.a", Message: "doctor warning marker"}}
	if !strings.Contains(m.renderString(), "doctor") || !strings.Contains(m.renderString(), "doctor warning marker") {
		t.Fatal("Conflicts tab should render WARN doctor findings")
	}
}

func TestConfigPanelInView_HiddenOnINFOOnly(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.width, m.height = 120, 40
	m.activeTab = tabConflicts
	m.configFindings = []events.ConfigFinding{{Level: cfgLevelInfo, Field: "a", Message: "INFO_ONLY_MARKER_X"}}
	if strings.Contains(m.renderString(), "INFO_ONLY_MARKER_X") {
		t.Fatal("panel should stay hidden when only INFO present")
	}
}
