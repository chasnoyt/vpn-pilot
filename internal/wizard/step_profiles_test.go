package wizard

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
)

// advanceToProfiles walks welcome → singbox → clients → profiles.
// Leaves the wizard on the profiles step in list mode.
func advanceToProfiles(t *testing.T, w *Model) {
	t.Helper()
	if shouldInstallStubSystem(w.sys) {
		w.sys = stubSystem()
	}
	advanceToClients(t, w)
	_ = update(t, w, "n") // clients → profiles
	if got := w.steps[w.current].Name(); got != profilesStepName {
		t.Fatalf("advanceToProfiles: landed on %q, want profiles", got)
	}
}

func multiProfileCfg() *config.Config {
	c := multiClientCfg() // ac-corp, karing, ov-home
	c.Profiles = map[string][]string{
		"corp": {"ac-corp"},
		"home": {"ov-home"},
	}
	c.DefaultProfile = "corp"
	return c
}

// ---- list view ----

func TestProfilesStep_ListShowsProfilesAlphabetically(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	v := w.RenderString()
	iCorp := strings.Index(v, "corp")
	iHome := strings.Index(v, "home")
	if iCorp < 0 || iHome < 0 {
		t.Fatalf("both profile names expected in view; got:\n%s", v)
	}
	if !(iCorp < iHome) {
		t.Errorf("profiles not alphabetical (corp=%d home=%d)", iCorp, iHome)
	}
}

func TestProfilesStep_EmptyProfilesShowsPrompt(t *testing.T) {
	c := testCfg()
	c.Profiles = nil
	c.DefaultProfile = ""
	w := New(c, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	v := w.RenderString()
	if !strings.Contains(v, "none yet") {
		t.Errorf("empty profiles should show a prompt; got:\n%s", v)
	}
}

func TestProfilesStep_FocusWrapsWithArrows(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "down")
	if s.listFocus != 1 {
		t.Errorf("down: focus=%d, want 1", s.listFocus)
	}
	_ = update(t, w, "down") // wraps to 0
	if s.listFocus != 0 {
		t.Errorf("down-wrap: focus=%d, want 0", s.listFocus)
	}
	_ = update(t, w, "up") // wraps to 1
	if s.listFocus != 1 {
		t.Errorf("up-wrap: focus=%d, want 1", s.listFocus)
	}
}

func TestProfilesStep_NAdvancesToDefaultProfile(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	_ = update(t, w, "n")
	if name := w.steps[w.current].Name(); name != defaultProfileStepName {
		t.Errorf("[n] on profiles should go to defaultProfile, got %q", name)
	}
}

func TestProfilesStep_LeftGoesBackToClients(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	_ = update(t, w, "left")
	if name := w.steps[w.current].Name(); name != clientsStepName {
		t.Errorf("[←] on profiles should go to clients, got %q", name)
	}
}

func TestProfilesStep_EscCancelsWizard(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	cmd := update(t, w, "esc")
	if cmd == nil {
		t.Fatal("esc on profiles should emit DoneMsg cmd")
	}
	done, ok := cmd().(DoneMsg)
	if !ok || done.Saved || done.RestartRequested {
		t.Errorf("esc should produce zero DoneMsg, got %+v", done)
	}
}

// ---- add blocked when no clients ----

func TestProfilesStep_AddBlockedWhenNoClients(t *testing.T) {
	c := testCfg()
	c.Clients = nil
	c.Profiles = nil
	c.DefaultProfile = ""
	w := New(c, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "a")
	// Mode must stay list (editor didn't open).
	if s.mode != profilesModeList {
		t.Errorf("[a] with no clients should not open editor; mode=%v", s.mode)
	}
	if name := w.steps[w.current].Name(); name != profilesStepName {
		t.Errorf("[a] with no clients must not transition; got %q", name)
	}
}

// ---- add happy path ----

func TestProfilesStep_AddOpensEditorWithBlankName(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "a")
	if s.mode != profilesModeEditor {
		t.Errorf("[a] should open editor mode, got %v", s.mode)
	}
	if s.nameFld.input.Value() != "" {
		t.Errorf("add RunBy: name should be blank, got %q", s.nameFld.input.Value())
	}
	if s.editOrigName != "" {
		t.Errorf("add RunBy: editOrigName should be empty, got %q", s.editOrigName)
	}
}

func TestProfilesStep_AddCommitCreatesProfile(t *testing.T) {
	cfg := multiProfileCfg() // has corp, home profiles; clients: ac-corp, karing, ov-home
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "a") // open editor

	// Type name.
	typeInto(t, w, "full")

	// Move focus to client rows and check two of them.
	// editFocus=0 → name, editFocus=1 → first client (ac-corp, sorted).
	_ = update(t, w, "tab") // focus → ac-corp
	_ = update(t, w, " ")   // check ac-corp
	_ = update(t, w, "tab") // focus → karing
	_ = update(t, w, " ")   // check karing
	// ov-home stays unchecked.

	_ = update(t, w, "enter")

	if s.mode != profilesModeList {
		t.Errorf("after commit should return to list mode, got %v", s.mode)
	}
	got, ok := cfg.Profiles["full"]
	if !ok {
		t.Fatal("profile 'full' not created")
	}
	if !reflect.DeepEqual(got, []string{"ac-corp", "karing"}) {
		t.Errorf("members = %v, want [ac-corp karing]", got)
	}
}

// ---- edit ----

func TestProfilesStep_EditOpensEditorWithPrefilledData(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	// Sorted profiles: corp(0), home(1). Focus=0 → corp.
	_ = update(t, w, "e")
	if s.mode != profilesModeEditor {
		t.Errorf("[e] should open editor, got %v", s.mode)
	}
	if s.editOrigName != "corp" {
		t.Errorf("editOrigName = %q, want corp", s.editOrigName)
	}
	if s.nameFld.input.Value() != "corp" {
		t.Errorf("name pre-fill = %q, want corp", s.nameFld.input.Value())
	}
	// ac-corp should be checked (member of corp), others unchecked.
	found := false
	for _, row := range s.clients {
		if row.name == "ac-corp" && row.checked {
			found = true
		}
		if row.name != "ac-corp" && row.checked {
			t.Errorf("client %q should not be checked in corp profile", row.name)
		}
	}
	if !found {
		t.Error("ac-corp should be checked (it's in the corp profile)")
	}
}

func TestProfilesStep_EditRoundTripPreservesMembers(t *testing.T) {
	cfg := multiProfileCfg()
	before := append([]string(nil), cfg.Profiles["corp"]...)
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	_ = update(t, w, "e")     // edit corp
	_ = update(t, w, "enter") // commit without changes
	if got := cfg.Profiles["corp"]; !reflect.DeepEqual(got, before) {
		t.Errorf("edit round-trip mutated members.\nbefore: %v\nafter:  %v", before, got)
	}
}

func TestProfilesStep_EditRenameUpdatesProfile(t *testing.T) {
	cfg := multiProfileCfg()
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "e") // edit corp (focus=0)
	// Clear name and type new one.
	for i := 0; i < 10; i++ {
		_ = update(t, w, "backspace")
	}
	typeInto(t, w, "corp-new")
	_ = update(t, w, "enter")

	if _, stillThere := cfg.Profiles["corp"]; stillThere {
		t.Error("rename should remove old key corp")
	}
	if _, ok := cfg.Profiles["corp-new"]; !ok {
		t.Error("rename should create new key corp-new")
	}
	if s.mode != profilesModeList {
		t.Errorf("after commit, mode should be list; got %v", s.mode)
	}
}

func TestProfilesStep_EditRenameUpdatesDefaultProfile(t *testing.T) {
	cfg := multiProfileCfg() // DefaultProfile = "corp"
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	// Focus=0 → corp (the default). Edit it.
	_ = update(t, w, "e")
	for i := 0; i < 10; i++ {
		_ = update(t, w, "backspace")
	}
	typeInto(t, w, "corp-hq")
	_ = update(t, w, "enter")

	if cfg.DefaultProfile != "corp-hq" {
		t.Errorf("DefaultProfile = %q, want corp-hq after rename", cfg.DefaultProfile)
	}
}

// ---- delete ----

func TestProfilesStep_DeleteRemovesProfile(t *testing.T) {
	cfg := multiProfileCfg()
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	// Focus=0 → corp.
	_ = update(t, w, "x")

	if _, stillThere := cfg.Profiles["corp"]; stillThere {
		t.Error("[x] should have deleted corp")
	}
	if name := w.steps[w.current].Name(); name != profilesStepName {
		t.Errorf("[x] must not leave profiles step; got %q", name)
	}
}

func TestProfilesStep_DeleteResetsDefaultProfile(t *testing.T) {
	cfg := multiProfileCfg() // DefaultProfile="corp", profiles: corp, home
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	// Focus=0 → corp (the default). Delete it.
	_ = update(t, w, "x")

	// Remaining: home. DefaultProfile should reset to "home".
	if cfg.DefaultProfile != "home" {
		t.Errorf("DefaultProfile = %q after deleting default; want home", cfg.DefaultProfile)
	}
}

func TestProfilesStep_DeleteLastProfileClearsDefault(t *testing.T) {
	cfg := testCfg()
	cfg.Profiles = map[string][]string{"only": {"ov-home"}}
	cfg.DefaultProfile = "only"
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	_ = update(t, w, "x")

	if cfg.DefaultProfile != "" {
		t.Errorf("DefaultProfile = %q after deleting last profile; want empty", cfg.DefaultProfile)
	}
	if len(cfg.Profiles) != 0 {
		t.Errorf("cfg.Profiles should be empty; got %v", cfg.Profiles)
	}
}

// ---- client toggle and reorder ----

func TestProfilesStep_ClientCheckboxToggle(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "a") // open editor (add mode)
	// editFocus=0 → name. Tab to first client row.
	_ = update(t, w, "tab") // focus → clients[0]
	if s.clients[0].checked {
		t.Fatal("client should start unchecked in add mode")
	}
	_ = update(t, w, " ") // toggle → checked
	if !s.clients[0].checked {
		t.Error("space should check the focused client")
	}
	_ = update(t, w, " ") // toggle again → unchecked
	if s.clients[0].checked {
		t.Error("second space should uncheck the focused client")
	}
}

func TestProfilesStep_ClientReorderShiftUpDown(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "a") // open editor; sorted: ac-corp, karing, ov-home
	origNames := make([]string, len(s.clients))
	for i, c := range s.clients {
		origNames[i] = c.name
	}
	// Focus on row 1 (karing, index 0 in clients).
	_ = update(t, w, "tab")      // focus → clients[0] = ac-corp
	_ = update(t, w, "tab")      // focus → clients[1] = karing
	_ = update(t, w, "shift+up") // swap clients[1] and clients[0] → karing, ac-corp, ov-home
	if s.clients[0].name != "karing" || s.clients[1].name != "ac-corp" {
		t.Errorf("after shift+up: [0]=%q [1]=%q, want karing/ac-corp",
			s.clients[0].name, s.clients[1].name)
	}
	// Focus should have moved up (editFocus 2→1, i.e. clients[0]).
	if s.editFocus != 1 {
		t.Errorf("editFocus after shift+up = %d, want 1", s.editFocus)
	}

	// shift+down from clients[0]: swap karing and ac-corp → ac-corp, karing, ov-home
	_ = update(t, w, "shift+down")
	if s.clients[0].name != "ac-corp" || s.clients[1].name != "karing" {
		t.Errorf("after shift+down: [0]=%q [1]=%q, want ac-corp/karing",
			s.clients[0].name, s.clients[1].name)
	}
}

func TestProfilesStep_ShiftUpNoOpAtTop(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "a")
	origFirst := s.clients[0].name
	// Move to first client row.
	_ = update(t, w, "tab")      // focus → clients[0]
	_ = update(t, w, "shift+up") // no-op: can't go above first row
	if s.clients[0].name != origFirst {
		t.Errorf("shift+up at top should not reorder; clients[0]=%q", s.clients[0].name)
	}
	if s.editFocus != 1 {
		t.Errorf("editFocus should remain at 1; got %d", s.editFocus)
	}
}

// ---- validation ----

func TestProfilesStep_NameRequiredOnCommit(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "a")
	// Don't type a name. Try to commit.
	_ = update(t, w, "enter")
	if s.editErr == "" {
		t.Error("empty name should produce a validation error")
	}
	if s.mode != profilesModeEditor {
		t.Errorf("failed commit should keep user in editor; mode=%v", s.mode)
	}
}

func TestProfilesStep_DuplicateNameRejected(t *testing.T) {
	cfg := multiProfileCfg() // has "corp" and "home"
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "a")
	typeInto(t, w, "home") // collides
	_ = update(t, w, "enter")
	if s.editErr == "" {
		t.Error("duplicate profile name should fail validation")
	}
}

// ---- cancel ----

func TestProfilesStep_EscFromEditorReturnsToList(t *testing.T) {
	cfg := multiProfileCfg()
	snapshot := len(cfg.Profiles)
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	advanceToProfiles(t, w)
	s := w.steps[w.current].(*profilesStep)
	_ = update(t, w, "a")
	typeInto(t, w, "garbage")
	cmd := update(t, w, "esc")
	if cmd != nil {
		t.Errorf("esc from editor should not emit DoneMsg; got %T", cmd())
	}
	if s.mode != profilesModeList {
		t.Errorf("esc from editor should return to list mode; got %v", s.mode)
	}
	if len(cfg.Profiles) != snapshot {
		t.Errorf("esc must not mutate cfg.Profiles; len=%d was %d", len(cfg.Profiles), snapshot)
	}
}

// ---- view ----

func TestProfilesStep_ViewNonEmpty(t *testing.T) {
	w := New(multiProfileCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.width, w.height = 100, 40
	advanceToProfiles(t, w)
	v := w.RenderString()
	if !strings.Contains(v, "Profiles") {
		t.Errorf("profiles view should mention 'Profiles'; got:\n%s", v)
	}
}
