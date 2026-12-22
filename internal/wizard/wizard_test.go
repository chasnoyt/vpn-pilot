package wizard

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"gopkg.in/yaml.v3"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

// stubSystem returns a System with safe no-op / empty-value implementations
// so tests walking the full step list don't shell out to PowerShell or touch
// the filesystem. Individual tests that need discover behaviour assign their
// own fakes on top of the returned struct.
func stubSystem() System {
	return System{
		Adapters:       func() []discover.Adapter { return nil },
		ParseSingBox:   func(string) (discover.SingBoxInfo, error) { return discover.SingBoxInfo{}, nil },
		FileExists:     func(string) bool { return false },
		FindBinaries:   func() map[string]discover.Binary { return nil },
		ListeningPorts: func() []discover.Port { return nil },
	}
}

func shouldInstallStubSystem(sys System) bool {
	return isZeroSystem(sys) || isLiveSystem(sys)
}

func isZeroSystem(sys System) bool {
	return sys.Adapters == nil &&
		sys.ParseSingBox == nil &&
		sys.FileExists == nil &&
		sys.FindBinaries == nil &&
		sys.ListeningPorts == nil
}

func isLiveSystem(sys System) bool {
	if sys.Adapters == nil {
		return false
	}
	return reflect.ValueOf(sys.Adapters).Pointer() == reflect.ValueOf(discover.Adapters).Pointer()
}

func testCfg() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			Path:        "C:/singbox/sing-box.exe",
			Config:      "C:/singbox/config.json",
			TUNAdapters: []string{"VPN Pilot (sing-box-tun)"},
		},
		Clients: map[string]config.ClientSpec{
			"ov-home": {
				RunBy:     config.RunByUser,
				Type:      config.TypeTunnel,
				Adapter:   "OV-Home",
				Profile:   "home.ovpn",
				Hint:      "Запустите OpenVPN GUI и подключитесь к профилю home.ovpn.",
				WaitForUp: 30 * time.Second,
			},
		},
		Profiles: map[string][]string{
			"home": {"ov-home"},
		},
		DefaultProfile: "home",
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

func keyMsg(s string) tea.KeyMsg {
	switch s {
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEsc}
	case "left":
		return tea.KeyPressMsg{Code: tea.KeyLeft}
	case "right":
		return tea.KeyPressMsg{Code: tea.KeyRight}
	case "shift+up":
		return tea.KeyPressMsg{Code: tea.KeyUp, Mod: tea.ModShift}
	case "shift+down":
		return tea.KeyPressMsg{Code: tea.KeyDown, Mod: tea.ModShift}
	case "tab":
		return tea.KeyPressMsg{Code: tea.KeyTab}
	case "shift+tab":
		return tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "backspace":
		return tea.KeyPressMsg{Code: tea.KeyBackspace}
	case "":
		return tea.KeyPressMsg{}
	}
	// Single-rune printable keys: Code holds the rune, Text mirrors the input.
	runes := []rune(s)
	return tea.KeyPressMsg{Code: runes[0], Text: s}
}

func update(t *testing.T, m *Model, k string) tea.Cmd {
	t.Helper()
	_, cmd := m.Update(keyMsg(k))
	return cmd
}

func TestWizard_EscFromStep1ReturnsDone(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "config.yaml")
	w := New(testCfg(), tmp)
	cmd := update(t, w, "esc")
	if cmd == nil {
		t.Fatal("esc on welcome should emit a DoneMsg cmd, got nil")
	}
	msg := cmd()
	done, ok := msg.(DoneMsg)
	if !ok {
		t.Fatalf("expected DoneMsg, got %T", msg)
	}
	if done.Saved || done.RestartRequested {
		t.Errorf("cancel should emit zero DoneMsg, got %+v", done)
	}
	// File should NOT have been written.
	if _, err := os.Stat(tmp); !os.IsNotExist(err) {
		t.Errorf("cancel should not write file (stat err = %v)", err)
	}
}

// advanceToReview walks welcome → singbox → clients → profiles →
// defaultProfile → routing → supervisor → review.
func advanceToReview(t *testing.T, w *Model) {
	t.Helper()
	_ = update(t, w, "enter") // welcome → singbox
	_ = update(t, w, "enter") // singbox → clients
	_ = update(t, w, "n")     // clients → profiles
	_ = update(t, w, "n")     // profiles → defaultProfile
	_ = update(t, w, "enter") // defaultProfile → routing
	_ = update(t, w, "n")     // routing → supervisor
	_ = update(t, w, "enter") // supervisor → review
	if got := w.steps[w.current].Name(); got != "review" {
		t.Fatalf("advanceToReview: landed on %q, want review", got)
	}
}

func TestWizard_SaveEmitsDoneSaved(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "config.yaml")
	w := New(testCfg(), tmp)
	w.sys = stubSystem()
	advanceToReview(t, w)
	// review → save (advances to postSave, no cmd yet)
	if cmd := update(t, w, "s"); cmd != nil {
		t.Fatalf("save from review should not emit a cmd, got %T", cmd())
	}
	if w.steps[w.current].Name() != "postSave" {
		t.Fatalf("after save, current step = %q, want postSave", w.steps[w.current].Name())
	}
	if _, err := os.Stat(tmp); err != nil {
		t.Fatalf("config not written after save: %v", err)
	}
	// postSave → esc: Saved=true, Restart=false
	cmd := update(t, w, "esc")
	if cmd == nil {
		t.Fatal("esc on postSave should emit a DoneMsg cmd, got nil")
	}
	done := cmd().(DoneMsg)
	if !done.Saved || done.RestartRequested {
		t.Errorf("want Saved=true Restart=false, got %+v", done)
	}
}

func TestWizard_RestartEmitsDoneRestart(t *testing.T) {
	tmp := filepath.Join(t.TempDir(), "config.yaml")
	w := New(testCfg(), tmp)
	w.sys = stubSystem()
	advanceToReview(t, w)
	_ = update(t, w, "s")
	cmd := update(t, w, "r")
	if cmd == nil {
		t.Fatal("r on postSave should emit a DoneMsg cmd, got nil")
	}
	done := cmd().(DoneMsg)
	if !done.Saved || !done.RestartRequested {
		t.Errorf("want Saved=true Restart=true, got %+v", done)
	}
}

func TestWizard_ReviewBackGoesToSupervisor(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	advanceToReview(t, w)
	_ = update(t, w, "left")
	if w.steps[w.current].Name() != "supervisor" {
		t.Errorf("left on review should go to supervisor, got %q", w.steps[w.current].Name())
	}
}

func TestWizard_ViewNonEmptyPerStep(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	w.width, w.height = 100, 40
	if v := w.RenderString(); v == "" {
		t.Error("welcome view should not be empty")
	}
	_ = update(t, w, "enter") // → singbox
	if v := w.RenderString(); v == "" {
		t.Error("singbox view should not be empty")
	}
	_ = update(t, w, "enter") // → clients
	if v := w.RenderString(); v == "" {
		t.Error("clients view should not be empty")
	}
	_ = update(t, w, "n") // → profiles
	if v := w.RenderString(); v == "" {
		t.Error("profiles view should not be empty")
	}
	_ = update(t, w, "n") // → defaultProfile
	if v := w.RenderString(); v == "" {
		t.Error("defaultProfile view should not be empty")
	}
	_ = update(t, w, "enter") // → routing
	if v := w.RenderString(); v == "" {
		t.Error("routing view should not be empty")
	}
	_ = update(t, w, "n") // → supervisor
	if v := w.RenderString(); v == "" {
		t.Error("supervisor view should not be empty")
	}
	_ = update(t, w, "enter") // → review
	if v := w.RenderString(); v == "" {
		t.Error("review view should not be empty")
	}
	_ = update(t, w, "s") // → postSave
	if v := w.RenderString(); v == "" {
		t.Error("post-save view should not be empty")
	}
}

func TestWizard_NarrowTerminal(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	w.width, w.height = 40, 20
	// Should not panic at any step.
	_ = w.RenderString()
	_ = update(t, w, "enter") // singbox
	_ = w.RenderString()
	_ = update(t, w, "enter") // clients
	_ = w.RenderString()
	_ = update(t, w, "n") // profiles
	_ = w.RenderString()
	_ = update(t, w, "n") // defaultProfile
	_ = w.RenderString()
	_ = update(t, w, "enter") // routing
	_ = w.RenderString()
	_ = update(t, w, "n") // supervisor
	_ = w.RenderString()
	_ = update(t, w, "enter") // review
	_ = w.RenderString()
	_ = update(t, w, "s") // postSave
	_ = w.RenderString()
}

func TestWriter_RoundTrip(t *testing.T) {
	// Parse the example file without running config.validate (which requires
	// the sing-box binary to exist on disk).
	raw, err := os.ReadFile("../../config.example.yaml")
	if err != nil {
		t.Fatalf("read example: %v", err)
	}
	var cfg1 config.Config
	if err := yaml.Unmarshal(raw, &cfg1); err != nil {
		t.Fatalf("parse example: %v", err)
	}
	rendered, err := Render(&cfg1)
	if err != nil {
		t.Fatalf("render: %v", err)
	}
	var cfg2 config.Config
	if err := yaml.Unmarshal(rendered, &cfg2); err != nil {
		t.Fatalf("re-parse: %v\n---rendered---\n%s", err, rendered)
	}
	if !reflect.DeepEqual(cfg1, cfg2) {
		t.Errorf("roundtrip mismatch\nwant: %+v\ngot:  %+v\nrendered:\n%s", cfg1, cfg2, rendered)
	}
}

func TestWriter_SaveCreatesBackup(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(target, []byte("original: yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	bp, err := Save(testCfg(), target)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if bp == "" {
		t.Fatal("expected backup path when target pre-existed")
	}
	if _, err := os.Stat(bp); err != nil {
		t.Errorf("backup not created: %v", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Errorf("target not rewritten: %v", err)
	}
}

func TestWriter_SaveNoBackupWhenFresh(t *testing.T) {
	target := filepath.Join(t.TempDir(), "config.yaml")
	bp, err := Save(testCfg(), target)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if bp != "" {
		t.Errorf("expected empty backup path when target is fresh, got %q", bp)
	}
}

// TestWizard_FullFlow_AddsOneClient walks every wizard step from welcome to
// postSave, adding a new AnyConnect client via the preset picker along the way.
// Verifies step ordering (C5.9), review content (C5.8), and file output.
func TestWizard_FullFlow_AddsOneClient(t *testing.T) {
	// Start with sing-box paths but no clients/profiles so we can add one.
	cfg := testCfg()
	cfg.Clients = nil
	cfg.Profiles = nil
	cfg.DefaultProfile = ""

	tmp := filepath.Join(t.TempDir(), "config.yaml")
	w := New(cfg, tmp)
	w.sys = stubSystem()

	_ = update(t, w, "enter") // welcome → singbox (accept defaults)
	_ = update(t, w, "enter") // singbox → clients list

	if got := w.steps[w.current].Name(); got != clientsStepName {
		t.Fatalf("expected clients step, got %q", got)
	}

	// clients list → open picker → select anyconnect (first preset, focus=0)
	_ = update(t, w, "a")     // clients list → picker
	_ = update(t, w, "enter") // picker → presetForm (anyconnect)

	if got := w.steps[w.current].Name(); got != "presetForm" {
		t.Fatalf("expected presetForm step, got %q", got)
	}

	// preset form: focus=0 is name field ("anyconnect"); tab to adapter, type it
	_ = update(t, w, "tab")                  // name → adapter field
	_ = update(t, w, "Cisco AnyConnect VPN") // type adapter name
	_ = update(t, w, "enter")                // commit → back to clients list

	if got := w.steps[w.current].Name(); got != clientsStepName {
		t.Fatalf("after preset commit expected clients, got %q", got)
	}
	if _, ok := w.cfg.Clients["anyconnect"]; !ok {
		t.Fatalf("expected client 'anyconnect' in cfg after add, keys: %v", w.cfg.Clients)
	}

	// clients → profiles → defaultProfile → routing → supervisor → review
	_ = update(t, w, "n")     // clients → profiles
	_ = update(t, w, "n")     // profiles → defaultProfile (no profiles → passes through)
	_ = update(t, w, "enter") // defaultProfile → routing
	_ = update(t, w, "n")     // routing → supervisor
	_ = update(t, w, "enter") // supervisor → review

	if got := w.steps[w.current].Name(); got != reviewStepName {
		t.Fatalf("expected review step, got %q", got)
	}

	// review → save → postSave
	if cmd := update(t, w, "s"); cmd != nil {
		t.Fatalf("[s] on review should not return a cmd, got %T", cmd())
	}
	if got := w.steps[w.current].Name(); got != "postSave" {
		t.Fatalf("after save expected postSave, got %q", got)
	}

	// File must exist.
	if _, err := os.Stat(tmp); err != nil {
		t.Fatalf("config file not written: %v", err)
	}

	// Client must have the correct adapter.
	spec := w.cfg.Clients["anyconnect"]
	if spec.Adapter != "Cisco AnyConnect VPN" {
		t.Errorf("adapter = %q, want 'Cisco AnyConnect VPN'", spec.Adapter)
	}
	if spec.RunBy != config.RunByUser {
		t.Errorf("run_by = %q, want user", spec.RunBy)
	}
}
