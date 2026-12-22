package wizard

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

// Step-name locators kept in sync with Name() implementations.
const (
	singboxStepName        = "singbox"
	clientsStepName        = "clients"
	profilesStepName       = "profiles"
	defaultProfileStepName = "defaultProfile"
	routingStepName        = "routing"
	supervisorStepName     = "supervisor"
	reviewStepName         = "review"
)

// ---- helpers ----

// findSbField returns the first field matching key, or nil.
func findSbField(s *singboxStep, key sbKey) *sbField {
	for _, f := range s.fields {
		if f.key == key {
			return f
		}
	}
	return nil
}

// focusSbField moves focus to the first field of the given key.
func focusSbField(s *singboxStep, key sbKey) {
	for i, f := range s.fields {
		if f.key == key {
			s.focus = i
			s.applyFocus()
			return
		}
	}
}

// ---- sing-box step ----

func TestSingboxStep_PrefillsFromManualConfig(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	_ = update(t, w, "enter") // welcome → singbox
	if name := w.steps[w.current].Name(); name != singboxStepName {
		t.Fatalf("expected singbox step, got %q", name)
	}
	s := w.steps[w.current].(*singboxStep)
	_ = s.View(w) // prime

	// testCfg has Config set and Mode empty -> inferredMode = manual.
	mode := findSbField(s, sbKeyMode)
	if mode == nil {
		t.Fatal("expected mode field")
	}
	if mode.options[mode.idx] != config.SingBoxConfigModeManual {
		t.Errorf("mode = %q, want manual", mode.options[mode.idx])
	}
	path := findSbField(s, sbKeyPath)
	if path == nil || path.text.input.Value() != "C:/singbox/sing-box.exe" {
		t.Errorf("path field prefill wrong: %+v", path)
	}
	cfgField := findSbField(s, sbKeyConfig)
	if cfgField == nil || cfgField.text.input.Value() != "C:/singbox/config.json" {
		t.Errorf("config field prefill wrong: %+v", cfgField)
	}
	if s.tunAdaptersBan == "" {
		t.Error("legacy tun_adapters banner should be set from testCfg")
	}
}

func TestSingboxStep_FreshConfigDefaultsToAuto(t *testing.T) {
	cfg := &config.Config{}
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	_ = update(t, w, "enter") // welcome → singbox
	s := w.steps[w.current].(*singboxStep)
	_ = s.View(w)
	mode := findSbField(s, sbKeyMode)
	if mode == nil || mode.options[mode.idx] != config.SingBoxConfigModeAuto {
		t.Errorf("empty-config should default to auto; got %+v", mode)
	}
	tun := findSbField(s, sbKeyTUNInterface)
	if tun == nil || tun.text.input.Value() != config.DefaultTUNInterface {
		t.Errorf("auto tun_interface should default to %q, got %+v",
			config.DefaultTUNInterface, tun)
	}
	cleanup := findSbField(s, sbKeyCleanup)
	if cleanup == nil || cleanup.options[cleanup.idx] != config.CleanupAuto {
		t.Errorf("cleanup should default to auto, got %+v", cleanup)
	}
	strict := findSbField(s, sbKeyTUNStrictRoute)
	if strict == nil || strict.options[strict.idx] != "true" {
		t.Errorf("tun_strict_route should default to true in wizard, got %+v", strict)
	}
}

func TestSingboxStep_ModeToggleRebuildsFields(t *testing.T) {
	cfg := &config.Config{}
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	_ = update(t, w, "enter") // → singbox
	s := w.steps[w.current].(*singboxStep)
	_ = s.View(w)
	// Focus=0 is mode picker. Toggle to manual via right.
	_ = update(t, w, "right")
	if findSbField(s, sbKeyConfig) == nil {
		t.Error("after toggling to manual, a config field must appear")
	}
	if findSbField(s, sbKeyCleanup) != nil {
		t.Error("after toggling to manual, cleanup field must disappear")
	}
	// Toggle back via space.
	_ = update(t, w, " ")
	if findSbField(s, sbKeyCleanup) == nil {
		t.Error("after toggling back to auto, cleanup field must reappear")
	}
}

func TestSingboxStep_CommitCapturesSingBoxInfoOnAdvance(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	w.sys.ParseSingBox = func(path string) (discover.SingBoxInfo, error) {
		if path != "C:/singbox/config.json" {
			t.Errorf("ParseSingBox got path %q, want testCfg's config.json", path)
		}
		return discover.SingBoxInfo{TUNInterfaceName: "custom-tun"}, nil
	}
	_ = update(t, w, "enter") // → singbox
	_ = update(t, w, "enter") // commit → clients
	if name := w.steps[w.current].Name(); name != clientsStepName {
		t.Fatalf("expected clients step after commit, got %q", name)
	}
	if w.sbInfo.TUNInterfaceName != "custom-tun" {
		t.Errorf("sbInfo.TUNInterfaceName = %q, want custom-tun", w.sbInfo.TUNInterfaceName)
	}
}

func TestSingboxStep_UnparseableConfigDoesNotBlockAdvance(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	w.sys.ParseSingBox = func(path string) (discover.SingBoxInfo, error) {
		return discover.SingBoxInfo{}, errors.New("parse: boom")
	}
	_ = update(t, w, "enter") // → singbox
	_ = update(t, w, "enter") // commit — parse error swallowed
	if name := w.steps[w.current].Name(); name != clientsStepName {
		t.Fatalf("parse error should not block step advance; got step %q", name)
	}
	if w.sbInfo.TUNInterfaceName != "" {
		t.Errorf("sbInfo should be zero-value on parse error, got %+v", w.sbInfo)
	}
}

func TestSingboxStep_TabCyclesFieldFocus(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	_ = update(t, w, "enter") // → singbox
	s := w.steps[w.current].(*singboxStep)
	_ = s.View(w)
	if s.focus != 0 {
		t.Fatalf("precondition: focus=0, got %d", s.focus)
	}
	_ = update(t, w, "tab")
	if s.focus != 1 {
		t.Errorf("tab should move focus to 1, got %d", s.focus)
	}
	_ = update(t, w, "shift+tab")
	if s.focus != 0 {
		t.Errorf("shift+tab should move back to 0, got %d", s.focus)
	}
}

func TestSingboxStep_LeftOnEmptyPathGoesBackToWelcome(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	_ = update(t, w, "enter") // → singbox
	s := w.steps[w.current].(*singboxStep)
	_ = s.View(w)
	focusSbField(s, sbKeyPath)
	pf := findSbField(s, sbKeyPath)
	pf.text.input.SetValue("") // cursor at position 0 → left navigates back
	_ = update(t, w, "left")
	if name := w.steps[w.current].Name(); name != "welcome" {
		t.Errorf("left on empty path should go to welcome, got %q", name)
	}
}

func TestSingboxStep_TypingAppendsToFocusedTextField(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	_ = update(t, w, "enter") // → singbox
	s := w.steps[w.current].(*singboxStep)
	_ = s.View(w)
	focusSbField(s, sbKeyPath)
	pf := findSbField(s, sbKeyPath)
	pf.text.input.SetValue("")
	_ = update(t, w, "/new/path")
	if pf.text.input.Value() != "/new/path" {
		t.Errorf("typing should fill path field; got %q", pf.text.input.Value())
	}
	_ = update(t, w, "backspace")
	if pf.text.input.Value() != "/new/pat" {
		t.Errorf("backspace should trim one rune; got %q", pf.text.input.Value())
	}
}

func TestSingboxStep_CommitTrimsSurroundingWhitespace(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	_ = update(t, w, "enter") // → singbox
	s := w.steps[w.current].(*singboxStep)
	_ = s.View(w)

	pf := findSbField(s, sbKeyPath)
	pf.text.input.SetValue("  /trim/me.exe  ")
	cf := findSbField(s, sbKeyConfig)
	if cf == nil {
		t.Fatal("testCfg should render manual-config config field")
	}
	cf.text.input.SetValue(" /also/trim.json ")
	_ = update(t, w, "enter") // commit

	if w.cfg.SingBox.Path != "/trim/me.exe" {
		t.Errorf("Path not trimmed: %q", w.cfg.SingBox.Path)
	}
	if w.cfg.SingBox.Config != "/also/trim.json" {
		t.Errorf("Config not trimmed: %q", w.cfg.SingBox.Config)
	}
}

func TestSingboxStep_AutoCommitSetsCleanupAndTUN(t *testing.T) {
	cfg := &config.Config{}
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	_ = update(t, w, "enter") // → singbox
	s := w.steps[w.current].(*singboxStep)
	_ = s.View(w)

	focusSbField(s, sbKeyTUNInterface)
	findSbField(s, sbKeyTUNInterface).text.input.SetValue("my-tun")
	focusSbField(s, sbKeyTUNStrictRoute)
	// Cycle strict_route true -> false.
	_ = update(t, w, "right")
	focusSbField(s, sbKeyCleanup)
	// Cycle cleanup auto → off.
	_ = update(t, w, "right")
	_ = update(t, w, "enter")

	if w.cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		t.Errorf("mode = %q, want auto", w.cfg.SingBox.ConfigMode)
	}
	if w.cfg.SingBox.TUNInterface != "my-tun" {
		t.Errorf("TUNInterface = %q, want my-tun", w.cfg.SingBox.TUNInterface)
	}
	if w.cfg.SingBox.Cleanup != config.CleanupOff {
		t.Errorf("Cleanup = %q, want off", w.cfg.SingBox.Cleanup)
	}
	if w.cfg.SingBox.TUNStrictRoute == nil || *w.cfg.SingBox.TUNStrictRoute {
		t.Fatalf("TUNStrictRoute = %v, want false", w.cfg.SingBox.TUNStrictRoute)
	}
	if w.cfg.SingBox.Config != "" {
		t.Errorf("Config should be cleared in auto config mode, got %q", w.cfg.SingBox.Config)
	}
}

func TestSingboxStep_LegacyTUNAdaptersBanner(t *testing.T) {
	cfg := &config.Config{SingBox: config.SingBox{TUNAdapters: []string{"a", "b", "c"}}}
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	_ = update(t, w, "enter") // → singbox
	s := w.steps[w.current].(*singboxStep)
	_ = s.View(w)
	if s.tunAdaptersBan == "" || !strings.Contains(s.tunAdaptersBan, `"a"`) {
		t.Errorf("banner not set or missing first entry: %q", s.tunAdaptersBan)
	}
	if len(cfg.SingBox.TUNAdapters) != 0 {
		t.Errorf("legacy tun_adapters should be cleared, got %v", cfg.SingBox.TUNAdapters)
	}
	if cfg.SingBox.TUNInterface != "a" {
		t.Errorf("first entry should fold into TUNInterface, got %q", cfg.SingBox.TUNInterface)
	}
}
