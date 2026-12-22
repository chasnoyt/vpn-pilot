package ui

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/wizard"
)

func wizardTestCfg() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			Path:        "C:/singbox/sing-box.exe",
			Config:      "C:/singbox/config.json",
			TUNAdapters: []string{"VPN Pilot (sing-box-tun)"},
		},
		Supervisor: config.Supervisor{
			ShutdownTimeout: 15 * time.Second,
			MaxRestarts:     10,
			RestartWindow:   5 * time.Minute,
		},
		Logging: config.Logging{
			File:       "./watchdog.log",
			MaxSizeMB:  1,
			MaxBackups: 0,
		},
	}
}

// modelWithWizardDeps builds a model ready to open the wizard via [w]. It
// seeds a fresh cfg + per-test cfgPath in t.TempDir so Save writes to a
// scratch file.
func modelWithWizardDeps(t *testing.T, cmdCh chan events.Command) model {
	t.Helper()
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), cmdCh)
	m.cfg = wizardTestCfg()
	m.cfgPath = filepath.Join(t.TempDir(), "config.yaml")
	return m
}

func TestModel_WizardOpensOnW(t *testing.T) {
	m := modelWithWizardDeps(t, make(chan events.Command, 4))
	if m.wizard != nil {
		t.Fatal("precondition: wizard should start nil")
	}
	m = sendKey(m, keyMsgFor("w"))
	if m.wizard == nil {
		t.Fatal("[w] should open the wizard sub-model")
	}
	// View switches to wizard-only rendering; dashboard sections must be gone.
	v := m.renderString()
	if strings.Contains(v, "Actions needed") || strings.Contains(v, "Clients —") {
		t.Errorf("dashboard sections should be hidden while wizard is on screen; view:\n%s", v)
	}
}

func TestModel_WizardBlocksDashboardKeys(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := modelWithWizardDeps(t, cmdCh)
	m = sendKey(m, keyMsgFor("w"))
	if m.wizard == nil {
		t.Fatal("wizard should be open")
	}
	// While wizard is active, dashboard hotkeys must not reach handleKey.
	for _, k := range []string{"r", "n", "p", "d", "c"} {
		m = sendKey(m, keyMsgFor(k))
	}
	select {
	case cmd := <-cmdCh:
		t.Errorf("no dashboard command should be sent while wizard is open; got %T", cmd)
	default:
	}
}

func TestModel_WizardKeepsUpdatingBackgroundState(t *testing.T) {
	m := modelWithWizardDeps(t, make(chan events.Command, 4))
	m = sendKey(m, keyMsgFor("w"))
	if m.wizard == nil {
		t.Fatal("wizard should be open")
	}
	// A client event arrives while the user is in the wizard — orchestrator
	// keeps running and the dashboard must stay current so it's fresh on exit.
	nm, _ := m.Update(eventMsg(events.Event{
		Client: "ac-corp",
		Kind:   events.Running,
		At:     time.Now(),
	}))
	m = nm.(model)
	if got := m.clientState["ac-corp"].kind; got != events.Running {
		t.Errorf("background event should still update clientState during wizard; got %v", got)
	}
}

func TestModel_WizardEscReturnsToDashboard(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := modelWithWizardDeps(t, cmdCh)
	m = sendKey(m, keyMsgFor("w"))
	// Welcome → esc triggers DoneMsg via the wizard's cmd; the host model
	// receives it on the next Update tick.
	_, cmd := m.Update(keyMsgFor("esc"))
	if cmd == nil {
		t.Fatal("esc on welcome should return a DoneMsg cmd")
	}
	done := cmd().(wizard.DoneMsg)
	nm, _ := m.Update(done)
	m = nm.(model)
	if m.wizard != nil {
		t.Error("DoneMsg should clear m.wizard")
	}
	// No shutdown command on plain cancel.
	select {
	case cmd := <-cmdCh:
		t.Errorf("no command should be sent on cancel; got %T", cmd)
	default:
	}
}

func TestModel_WizardSaveWithoutRestartLogsWarning(t *testing.T) {
	m := modelWithWizardDeps(t, make(chan events.Command, 4))
	m = sendKey(m, keyMsgFor("w"))
	// welcome → singbox → clients → profiles → defaultProfile → routing → supervisor → review
	_, _ = m.Update(keyMsgFor("enter")) // → singbox
	_, _ = m.Update(keyMsgFor("enter")) // → clients (wizardTestCfg has no clients)
	_, _ = m.Update(keyMsgFor("n"))     // → profiles (no clients added)
	_, _ = m.Update(keyMsgFor("n"))     // → defaultProfile (no profiles)
	_, _ = m.Update(keyMsgFor("enter")) // → routing
	_, _ = m.Update(keyMsgFor("n"))     // → supervisor
	_, _ = m.Update(keyMsgFor("enter")) // → review
	// Save is a key event forwarded to the wizard's step handler.
	nm, cmd := m.Update(keyMsgFor("s"))
	m = nm.(model)
	if cmd != nil {
		// Save itself doesn't return a cmd — it advances step in place.
		t.Fatalf("save step should advance in place, got cmd %T", cmd())
	}
	// Post-save → esc (Saved=true, Restart=false).
	_, cmd = m.Update(keyMsgFor("esc"))
	done := cmd().(wizard.DoneMsg)
	if !done.Saved || done.RestartRequested {
		t.Fatalf("want Saved=true Restart=false, got %+v", done)
	}
	nm, _ = m.Update(done)
	m = nm.(model)
	if m.wizard != nil {
		t.Error("wizard should be cleared after DoneMsg")
	}
	// handleWizardDone should have appended a warning log line.
	var found bool
	for _, l := range m.logs {
		if l.Level == events.LvlWarn && strings.Contains(l.Msg, "config saved") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected a WARN log about config saved+restart-needed; got %+v", m.logs)
	}
}

func TestModel_WizardRestartEmitsShutdown(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := modelWithWizardDeps(t, cmdCh)
	m = sendKey(m, keyMsgFor("w"))
	// welcome → singbox → clients → profiles → defaultProfile → routing → supervisor → review
	_, _ = m.Update(keyMsgFor("enter")) // → singbox
	_, _ = m.Update(keyMsgFor("enter")) // → clients (wizardTestCfg has no clients)
	_, _ = m.Update(keyMsgFor("n"))     // → profiles
	_, _ = m.Update(keyMsgFor("n"))     // → defaultProfile
	_, _ = m.Update(keyMsgFor("enter")) // → routing
	_, _ = m.Update(keyMsgFor("n"))     // → supervisor
	_, _ = m.Update(keyMsgFor("enter")) // → review
	_, _ = m.Update(keyMsgFor("s"))     // → postSave
	_, cmd := m.Update(keyMsgFor("r"))  // restart
	done := cmd().(wizard.DoneMsg)
	if !done.Saved || !done.RestartRequested {
		t.Fatalf("want Saved=true Restart=true, got %+v", done)
	}
	nm, _ := m.Update(done)
	m = nm.(model)
	if m.wizard != nil {
		t.Error("wizard should be cleared after DoneMsg")
	}
	select {
	case cmd := <-cmdCh:
		if _, ok := cmd.(events.CmdShutdown); !ok {
			t.Errorf("want CmdShutdown, got %T", cmd)
		}
	default:
		t.Error("RestartRequested should push CmdShutdown into cmds channel")
	}
}

func TestModel_WizardHotkeyNoOpWhenCfgMissing(t *testing.T) {
	// A model built without cfg/cfgPath should not open the wizard on [w].
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m = sendKey(m, keyMsgFor("w"))
	if m.wizard != nil {
		t.Error("wizard should stay nil when cfg/cfgPath are not set")
	}
}

func TestModel_WizardSuppressesFlash(t *testing.T) {
	prev := flashFn
	flashFn = func() { flashCount++ }
	t.Cleanup(func() {
		flashFn = prev
		flashCount = 0
	})
	flashCount = 0

	m := modelWithWizardDeps(t, make(chan events.Command, 4))
	m = sendKey(m, keyMsgFor("w"))
	// Force a transition that would normally trigger flash (Down client in
	// Actions panel). With wizard active, flashOnEdge must NOT fire.
	nm, _ := m.Update(eventMsg(events.Event{
		Client: "ac-corp",
		Kind:   events.Exited,
		At:     time.Now(),
	}))
	m = nm.(model)
	_ = m // keep reference to force update
	if flashCount != 0 {
		t.Errorf("flash should be suppressed while wizard is open; got flashCount=%d", flashCount)
	}
}

// package-level counter used by TestModel_WizardSuppressesFlash; tests that
// don't touch flashFn must not increment it.
var flashCount int
