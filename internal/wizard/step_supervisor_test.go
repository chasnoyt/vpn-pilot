package wizard

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// advanceToDefaultProfile walks welcome → singbox → clients → profiles →
// defaultProfile. Leaves the wizard on the defaultProfile step.
func advanceToDefaultProfile(t *testing.T, w *Model) {
	t.Helper()
	advanceToClients(t, w) // handles stubSystem when needed
	_ = update(t, w, "n")  // clients → profiles
	_ = update(t, w, "n")  // profiles → defaultProfile
	if got := w.steps[w.current].Name(); got != defaultProfileStepName {
		t.Fatalf("advanceToDefaultProfile: landed on %q, want %s", got, defaultProfileStepName)
	}
}

// advanceToSupervisor walks up to the supervisor step.
func advanceToSupervisor(t *testing.T, w *Model) {
	t.Helper()
	advanceToDefaultProfile(t, w)
	_ = update(t, w, "enter") // defaultProfile → routing
	_ = update(t, w, "n")     // routing → supervisor
	if got := w.steps[w.current].Name(); got != supervisorStepName {
		t.Fatalf("advanceToSupervisor: landed on %q, want %s", got, supervisorStepName)
	}
}

// ---- defaultProfile step ----

func TestDefaultProfileStep_PreSelectsCurrentDefault(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToDefaultProfile(t, w)
	s := w.steps[w.current].(*defaultProfileStep)
	names := sortedProfileNames(w.cfg.Profiles) // ["home"]
	wantIdx := 0
	for i, n := range names {
		if n == w.cfg.DefaultProfile {
			wantIdx = i
			break
		}
	}
	if s.focus != wantIdx {
		t.Errorf("focus = %d, want %d (index of %q)", s.focus, wantIdx, w.cfg.DefaultProfile)
	}
}

func TestDefaultProfileStep_DownAndUpMoveFocus(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToDefaultProfile(t, w)
	s := w.steps[w.current].(*defaultProfileStep)
	n := len(sortedProfileNames(w.cfg.Profiles)) // 2: corp, home
	s.focus = 0

	_ = update(t, w, "down")
	if s.focus != 1 {
		t.Errorf("down: want focus=1, got %d", s.focus)
	}
	_ = update(t, w, "up")
	if s.focus != 0 {
		t.Errorf("up: want focus=0, got %d", s.focus)
	}
	// wrap up from 0
	_ = update(t, w, "up")
	if s.focus != n-1 {
		t.Errorf("up-wrap: want focus=%d, got %d", n-1, s.focus)
	}
}

func TestDefaultProfileStep_EnterCommitsAndAdvancesToRouting(t *testing.T) {
	cfg := multiProfileCfg() // DefaultProfile = "corp", sorted names: corp(0), home(1)
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToDefaultProfile(t, w)
	s := w.steps[w.current].(*defaultProfileStep)
	_ = s.View(w) // prime so subsequent focus mutation is not overwritten by ensurePrimed

	s.focus = 1 // point at "home"
	_ = update(t, w, "enter")

	if got := w.steps[w.current].Name(); got != routingStepName {
		t.Fatalf("enter should advance to routing, got %q", got)
	}
	if w.cfg.DefaultProfile != "home" {
		t.Errorf("DefaultProfile = %q, want home", w.cfg.DefaultProfile)
	}
}

func TestDefaultProfileStep_DefaultRequiredWhenProfilesExist(t *testing.T) {
	// When profiles exist, [enter] must write a non-empty DefaultProfile.
	cfg := multiProfileCfg()
	cfg.DefaultProfile = "" // clear; wizard must restore it
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToDefaultProfile(t, w)
	// focus initialises to 0 (ensurePrimed: no match for "" → stays at 0)
	_ = update(t, w, "enter")
	if w.cfg.DefaultProfile == "" {
		t.Error("DefaultProfile must be non-empty after [enter] when profiles exist")
	}
	names := sortedProfileNames(cfg.Profiles)
	if w.cfg.DefaultProfile != names[0] {
		t.Errorf("DefaultProfile = %q, want %q (focus was 0)", w.cfg.DefaultProfile, names[0])
	}
}

func TestDefaultProfileStep_NoProfilesSkipsToRouting(t *testing.T) {
	cfg := testCfg()
	cfg.Profiles = nil
	cfg.DefaultProfile = ""
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToDefaultProfile(t, w)
	_ = update(t, w, "enter")
	if got := w.steps[w.current].Name(); got != routingStepName {
		t.Fatalf("no-profiles enter should advance to routing, got %q", got)
	}
	if w.cfg.DefaultProfile != "" {
		t.Errorf("DefaultProfile = %q, want empty when no profiles", w.cfg.DefaultProfile)
	}
}

func TestDefaultProfileStep_LeftGoesBackToProfiles(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToDefaultProfile(t, w)
	_ = update(t, w, "left")
	if got := w.steps[w.current].Name(); got != profilesStepName {
		t.Errorf("left on defaultProfile should go to profiles, got %q", got)
	}
}

func TestDefaultProfileStep_EscCancelsWizard(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToDefaultProfile(t, w)
	cmd := update(t, w, "esc")
	if cmd == nil {
		t.Fatal("esc should emit DoneMsg cmd")
	}
	done, ok := cmd().(DoneMsg)
	if !ok || done.Saved || done.RestartRequested {
		t.Errorf("esc should produce zero DoneMsg, got %+v", done)
	}
}

func TestDefaultProfileStep_ViewShowsAllProfiles(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToDefaultProfile(t, w)
	v := w.RenderString()
	if !strings.Contains(v, "corp") || !strings.Contains(v, "home") {
		t.Errorf("view should list all profiles; got:\n%s", v)
	}
}

func TestDefaultProfileStep_ViewNonEmpty(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToDefaultProfile(t, w)
	if v := w.RenderString(); v == "" {
		t.Error("defaultProfile view should not be empty")
	}
}

// ---- supervisor step ----

func TestSupervisorStep_PrefillsFromConfig(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToSupervisor(t, w)
	s := w.steps[w.current].(*supervisorStep)
	_ = s.View(w) // prime
	if !strings.Contains(s.fields[0].input.Value(), "15s") {
		t.Errorf("shutdown_timeout field = %q, want to contain 15s", s.fields[0].input.Value())
	}
	if s.fields[1].input.Value() != "10" {
		t.Errorf("max_restarts field = %q, want 10", s.fields[1].input.Value())
	}
	if !strings.Contains(s.fields[2].input.Value(), "5m") {
		t.Errorf("restart_window field = %q, want to contain 5m", s.fields[2].input.Value())
	}
}

func TestSupervisorStep_TabCyclesFields(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToSupervisor(t, w)
	s := w.steps[w.current].(*supervisorStep)
	_ = s.View(w) // prime
	if s.fieldIdx != 0 {
		t.Fatalf("precondition: fieldIdx=0, got %d", s.fieldIdx)
	}
	_ = update(t, w, "tab")
	if s.fieldIdx != 1 {
		t.Errorf("tab → field 1, got %d", s.fieldIdx)
	}
	_ = update(t, w, "tab")
	if s.fieldIdx != 2 {
		t.Errorf("tab → field 2, got %d", s.fieldIdx)
	}
	_ = update(t, w, "tab")
	if s.fieldIdx != 0 {
		t.Errorf("tab wrap → field 0, got %d", s.fieldIdx)
	}
	_ = update(t, w, "shift+tab")
	if s.fieldIdx != 2 {
		t.Errorf("shift+tab → field 2, got %d", s.fieldIdx)
	}
}

func TestSupervisorStep_DefaultsAreValidAndAdvance(t *testing.T) {
	// Pre-filled values from testCfg should parse cleanly; [enter] advances.
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToSupervisor(t, w)
	_ = update(t, w, "enter")
	if got := w.steps[w.current].Name(); got != reviewStepName {
		t.Fatalf("enter with default values should reach review, got %q", got)
	}
}

func TestSupervisorStep_CommitWritesBackToConfig(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToSupervisor(t, w)
	s := w.steps[w.current].(*supervisorStep)
	_ = s.View(w) // prime
	s.fields[0].input.SetValue("20s")
	s.fields[1].input.SetValue("5")
	s.fields[2].input.SetValue("2m")
	_ = update(t, w, "enter")
	if got := w.steps[w.current].Name(); got != reviewStepName {
		t.Fatalf("enter should advance to review, got %q", got)
	}
	if w.cfg.Supervisor.ShutdownTimeout != 20*time.Second {
		t.Errorf("ShutdownTimeout = %v, want 20s", w.cfg.Supervisor.ShutdownTimeout)
	}
	if w.cfg.Supervisor.MaxRestarts != 5 {
		t.Errorf("MaxRestarts = %d, want 5", w.cfg.Supervisor.MaxRestarts)
	}
	if w.cfg.Supervisor.RestartWindow != 2*time.Minute {
		t.Errorf("RestartWindow = %v, want 2m", w.cfg.Supervisor.RestartWindow)
	}
}

func TestSupervisorStep_InvalidDurationShowsError(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToSupervisor(t, w)
	s := w.steps[w.current].(*supervisorStep)
	_ = s.View(w) // prime
	s.fields[0].input.SetValue("notaduration")
	_ = update(t, w, "enter")
	if got := w.steps[w.current].Name(); got != supervisorStepName {
		t.Fatalf("invalid duration should not advance; got %q", got)
	}
	if s.err == "" {
		t.Error("s.err should be non-empty on invalid duration")
	}
}

func TestSupervisorStep_NegativeMaxRestartsShowsError(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToSupervisor(t, w)
	s := w.steps[w.current].(*supervisorStep)
	_ = s.View(w) // prime
	s.fields[1].input.SetValue("-1")
	_ = update(t, w, "enter")
	if got := w.steps[w.current].Name(); got != supervisorStepName {
		t.Fatalf("negative max_restarts should not advance; got %q", got)
	}
	if s.err == "" {
		t.Error("s.err should be non-empty for negative max_restarts")
	}
}

func TestSupervisorStep_LeftGoesBackToRouting(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToSupervisor(t, w)
	s := w.steps[w.current].(*supervisorStep)
	_ = s.View(w)                           // prime
	s.fields[s.fieldIdx].input.SetValue("") // cursor at position 0 → left navigates back
	_ = update(t, w, "left")
	if got := w.steps[w.current].Name(); got != routingStepName {
		t.Errorf("left on supervisor should go to routing, got %q", got)
	}
}

func TestSupervisorStep_EscCancelsWizard(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToSupervisor(t, w)
	cmd := update(t, w, "esc")
	if cmd == nil {
		t.Fatal("esc should emit DoneMsg cmd")
	}
	done, ok := cmd().(DoneMsg)
	if !ok || done.Saved || done.RestartRequested {
		t.Errorf("esc should produce zero DoneMsg, got %+v", done)
	}
}

func TestSupervisorStep_ViewNonEmpty(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToSupervisor(t, w)
	if v := w.RenderString(); v == "" {
		t.Error("supervisor view should not be empty")
	}
}
