package wizard

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
)

// advanceToClients walks welcome → singbox → clients. The wizard is left on
// the clients list in list mode with stubSystem wired. Tests that need a
// tailored System must set w.sys BEFORE calling — the helper preserves it and
// only installs stubSystem when w.sys is zero-valued or still wired to live discovery.
func advanceToClients(t *testing.T, w *Model) {
	t.Helper()
	if shouldInstallStubSystem(w.sys) {
		w.sys = stubSystem()
	}
	_ = update(t, w, "enter") // welcome → singbox
	_ = update(t, w, "enter") // singbox → clients
	if got := w.steps[w.current].Name(); got != clientsStepName {
		t.Fatalf("advanceToClients: landed on %q, want clients", got)
	}
}

func multiClientCfg() *config.Config {
	c := testCfg()
	c.Clients["ac-corp"] = config.ClientSpec{
		RunBy:     config.RunByUser,
		Type:      config.TypeTunnel,
		Kind:      config.KindCisco,
		Adapter:   "Cisco AnyConnect",
		Hint:      "Запустите Cisco AnyConnect.",
		WaitForUp: 60 * time.Second,
	}
	c.Clients["karing"] = config.ClientSpec{
		RunBy:     config.RunByMaster,
		Type:      config.TypeProxy,
		Kind:      config.KindKaring,
		Path:      `C:\karing\karing.exe`,
		Port:      7890,
		Stop:      config.StopKill,
		WaitForUp: 30 * time.Second,
	}
	return c
}

// ---- list view ----

func TestClientsStep_ListEnumeratesClientsAlphabetically(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToClients(t, w)
	v := w.RenderString()
	// sortedClientNames is alphabetical: ac-corp, karing, ov-home.
	iAc := strings.Index(v, "ac-corp")
	iKar := strings.Index(v, "karing")
	iOv := strings.Index(v, "ov-home")
	if iAc < 0 || iKar < 0 || iOv < 0 {
		t.Fatalf("all three client names expected in view; got:\n%s", v)
	}
	if !(iAc < iKar && iKar < iOv) {
		t.Errorf("client list not alphabetical (ac-corp=%d karing=%d ov-home=%d)", iAc, iKar, iOv)
	}
}

func TestClientsStep_EmptyClientsShowsPrompt(t *testing.T) {
	c := testCfg()
	c.Clients = nil
	c.Profiles = nil
	c.DefaultProfile = ""
	w := New(c, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToClients(t, w)
	v := w.RenderString()
	if !strings.Contains(v, "none yet") {
		t.Errorf("empty clients should show a prompt; got:\n%s", v)
	}
}

func TestClientsStep_FocusWrapsWithArrows(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToClients(t, w)
	s := w.steps[w.current].(*clientsStep)
	if s.focus != 0 {
		t.Fatalf("precondition: focus=0, got %d", s.focus)
	}
	_ = update(t, w, "down")
	if s.focus != 1 {
		t.Errorf("down: focus=%d, want 1", s.focus)
	}
	_ = update(t, w, "down")
	_ = update(t, w, "down")
	if s.focus != 0 {
		t.Errorf("down wrap: focus=%d, want 0 (after 3 downs on 3-client list)", s.focus)
	}
	_ = update(t, w, "up")
	if s.focus != 2 {
		t.Errorf("up wrap: focus=%d, want 2", s.focus)
	}
}

func TestClientsStep_NAdvancesToProfiles(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToClients(t, w)
	_ = update(t, w, "n")
	if name := w.steps[w.current].Name(); name != profilesStepName {
		t.Errorf("n on clients should go to profiles, got %q", name)
	}
}

func TestClientsStep_LeftGoesBackToSingbox(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToClients(t, w)
	_ = update(t, w, "left")
	if name := w.steps[w.current].Name(); name != singboxStepName {
		t.Errorf("left on clients should go to singbox, got %q", name)
	}
}

func TestClientsStep_EscCancelsWizard(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToClients(t, w)
	cmd := update(t, w, "esc")
	if cmd == nil {
		t.Fatal("esc on clients should emit DoneMsg cmd")
	}
	done, ok := cmd().(DoneMsg)
	if !ok || done.Saved || done.RestartRequested {
		t.Errorf("esc should produce zero DoneMsg, got %+v", done)
	}
}

// ---- preset picker ----

func TestClientsStep_AddOpensPresetPicker(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToClients(t, w)
	s := w.steps[w.current].(*clientsStep)
	if s.mode != clientsModeList {
		t.Fatalf("precondition: mode=list, got %v", s.mode)
	}
	_ = update(t, w, "a")
	if s.mode != clientsModePicker {
		t.Errorf("[a] should switch to picker mode, got %v", s.mode)
	}
	v := w.RenderString()
	if !strings.Contains(v, "pick a preset") {
		t.Errorf("picker view should mention preset choice; got:\n%s", v)
	}
	// All presets should appear in the list.
	for _, p := range Presets {
		if !strings.Contains(v, p.Display) {
			t.Errorf("picker missing preset %q; got:\n%s", p.Display, v)
		}
	}
}

func TestClientsStep_PickerArrowsMoveFocusWithWrap(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToClients(t, w)
	_ = update(t, w, "a")
	s := w.steps[w.current].(*clientsStep)
	if s.picker != 0 {
		t.Fatalf("precondition: picker=0, got %d", s.picker)
	}
	_ = update(t, w, "down")
	if s.picker != 1 {
		t.Errorf("picker down: got %d, want 1", s.picker)
	}
	_ = update(t, w, "up")
	_ = update(t, w, "up")
	want := len(Presets) - 1
	if s.picker != want {
		t.Errorf("picker up-wrap: got %d, want %d", s.picker, want)
	}
}

func TestClientsStep_PickerEnterOpensPresetForm(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	advanceToClients(t, w)
	_ = update(t, w, "a")
	s := w.steps[w.current].(*clientsStep)
	// Position on second preset (openvpn-gui) for a not-just-first choice.
	_ = update(t, w, "down")
	_ = update(t, w, "enter")
	if s.mode != clientsModeList {
		t.Errorf("clientsStep mode should be list after enter (user is on form now); got %v", s.mode)
	}
	if s.selectedPresetID != Presets[1].ID {
		t.Errorf("selectedPresetID = %q, want %q", s.selectedPresetID, Presets[1].ID)
	}
	if s.wantCustom {
		t.Error("wantCustom should stay false after preset enter")
	}
	if name := w.steps[w.current].Name(); name != "presetForm" {
		t.Fatalf("picker enter should transition to presetForm, got %q", name)
	}
	pf := w.steps[w.current].(*presetFormStep)
	if pf.preset == nil || pf.preset.ID != Presets[1].ID {
		t.Errorf("presetForm.preset = %+v, want preset id %q", pf.preset, Presets[1].ID)
	}
	if pf.originalName != "" {
		t.Errorf("add RunBy: originalName must be empty, got %q", pf.originalName)
	}
}

func TestClientsStep_PickerEscReturnsWithoutSelection(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToClients(t, w)
	_ = update(t, w, "a")
	s := w.steps[w.current].(*clientsStep)
	_ = update(t, w, "down") // move focus so we can prove esc clears state
	cmd := update(t, w, "esc")
	if cmd != nil {
		t.Errorf("esc from picker should NOT emit DoneMsg (that's only for list-mode esc); got %T", cmd())
	}
	if s.mode != clientsModeList {
		t.Errorf("esc from picker should return to list mode, got %v", s.mode)
	}
	if s.selectedPresetID != "" {
		t.Errorf("esc should clear selectedPresetID, got %q", s.selectedPresetID)
	}
	if s.wantCustom {
		t.Error("esc should clear wantCustom")
	}
}

func TestClientsStep_PickerCOpensCustomForm(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToClients(t, w)
	_ = update(t, w, "a")
	s := w.steps[w.current].(*clientsStep) // save ref before [c] changes m.current
	_ = update(t, w, "c")
	if !s.wantCustom {
		t.Error("[c] should set wantCustom=true")
	}
	if s.mode != clientsModeList {
		t.Errorf("[c] should return to list mode, got %v", s.mode)
	}
	if s.selectedPresetID != "" {
		t.Errorf("[c] should not latch a preset ID, got %q", s.selectedPresetID)
	}
	if name := w.steps[w.current].Name(); name != "customClient" {
		t.Errorf("[c] should transition to customClient step, got %q", name)
	}
}

// ---- edit / delete ----

// TestClientsStep_EditOpensPresetFormForMatchedClient proves that [e] on the
// focused row recognises the client via Match and transitions to presetForm
// in edit mode. multiClientCfg()'s first-in-sorted-order client is "ac-corp",
// which Match identifies as the anyconnect preset by hint substring.
func TestClientsStep_EditOpensPresetFormForMatchedClient(t *testing.T) {
	w := New(multiClientCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	advanceToClients(t, w)
	_ = update(t, w, "e")
	if name := w.steps[w.current].Name(); name != "presetForm" {
		t.Fatalf("[e] on focused client should transition to presetForm, got %q", name)
	}
	pf := w.steps[w.current].(*presetFormStep)
	if pf.preset == nil || pf.preset.ID != "anyconnect" {
		t.Errorf("presetForm.preset = %+v, want anyconnect", pf.preset)
	}
	if pf.originalName != "ac-corp" {
		t.Errorf("edit RunBy: originalName = %q, want ac-corp", pf.originalName)
	}
}

func TestClientsStep_EditOpensCustomFormForUnmatchedClient(t *testing.T) {
	cfg := multiClientCfg()
	// Add a run_by=cli client — no preset covers this run_by, so Match returns nil.
	cfg.Clients["cli-vpn"] = config.ClientSpec{
		RunBy:       config.RunByCLI,
		Type:        config.TypeTunnel,
		CLI:         "vpn.exe",
		ConnectArgs: []string{"connect"},
		Adapter:     "My VPN Adapter",
	}
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	advanceToClients(t, w)
	// Sorted: ac-corp(0), cli-vpn(1), karing(2), ov-home(3). Focus=0 by default.
	_ = update(t, w, "down") // focus → cli-vpn
	_ = update(t, w, "e")
	if name := w.steps[w.current].Name(); name != "customClient" {
		t.Fatalf("[e] on unmatched client should open customClient, got %q", name)
	}
	cf := w.steps[w.current].(*customClientStep)
	if cf.originalName != "cli-vpn" {
		t.Errorf("edit RunBy: originalName = %q, want cli-vpn", cf.originalName)
	}
}

func TestClientsStep_DeleteRemovesClientAndCleansProfiles(t *testing.T) {
	cfg := multiClientCfg()
	cfg.Profiles = map[string][]string{
		"corp": {"ac-corp", "karing"},
		"solo": {"ac-corp"},
	}
	cfg.DefaultProfile = "corp"
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	advanceToClients(t, w)
	// Sorted order: ac-corp(0), karing(1), ov-home(2). Focus=0 → ac-corp.
	_ = update(t, w, "x")

	if _, stillThere := cfg.Clients["ac-corp"]; stillThere {
		t.Error("[x] should have deleted ac-corp from cfg.Clients")
	}
	if got := cfg.Profiles["corp"]; len(got) != 1 || got[0] != "karing" {
		t.Errorf("profiles[corp] = %v, want [karing]", got)
	}
	if got := cfg.Profiles["solo"]; len(got) != 0 {
		t.Errorf("profiles[solo] = %v, want []", got)
	}
	// Must stay on clients step.
	if name := w.steps[w.current].Name(); name != "clients" {
		t.Errorf("[x] must not leave clients step; got %q", name)
	}
}
