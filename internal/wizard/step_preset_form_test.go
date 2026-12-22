package wizard

import (
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

// openPreset wizard → clients → picker → enter on the preset with the given
// ID. Leaves the wizard on presetForm in add mode. Callers that need custom
// discovery must set w.sys before calling; openPreset only installs the
// stubSystem defaults when w.sys is zero-valued or still wired to live discovery.
func openPreset(t *testing.T, w *Model, presetID string) *presetFormStep {
	t.Helper()
	if shouldInstallStubSystem(w.sys) {
		w.sys = stubSystem()
	}
	advanceToClients(t, w)
	_ = update(t, w, "a")
	for i, p := range Presets {
		if p.ID == presetID {
			// Move picker focus from 0 to i.
			for j := 0; j < i; j++ {
				_ = update(t, w, "down")
			}
			break
		}
	}
	_ = update(t, w, "enter")
	pf, ok := w.steps[w.current].(*presetFormStep)
	if !ok {
		t.Fatalf("expected current step to be presetForm, got %T", w.steps[w.current])
	}
	if pf.preset == nil || pf.preset.ID != presetID {
		t.Fatalf("presetForm.preset = %+v, want preset %q", pf.preset, presetID)
	}
	// Prime the form so tests can inspect .fields directly. In-production the
	// first Update/View does this; we skip rendering in tests.
	pf.ensurePrimed(w)
	return pf
}

// focusKind moves field focus to the first field whose kind matches. Fails
// the test if no such field exists.
func focusKind(t *testing.T, w *Model, pf *presetFormStep, kind formFieldKind) {
	t.Helper()
	target := -1
	for i, f := range pf.fields {
		if f.kind == kind {
			target = i
			break
		}
	}
	if target < 0 {
		t.Fatalf("no field with kind=%d in form", kind)
	}
	for pf.focus != target {
		_ = update(t, w, "tab")
	}
}

func typeInto(t *testing.T, w *Model, s string) {
	t.Helper()
	for _, r := range s {
		_ = update(t, w, string(r))
	}
}

// ---- happy-path add ----

func TestPresetForm_HappyAddAnyConnect(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	pf := openPreset(t, w, "anyconnect")

	// Clear name then type a fresh one.
	focusKind(t, w, pf, ffName)
	for i := 0; i < 40; i++ {
		_ = update(t, w, "backspace")
	}
	typeInto(t, w, "ac-qa")

	focusKind(t, w, pf, ffAdapter)
	for i := 0; i < 40; i++ {
		_ = update(t, w, "backspace")
	}
	typeInto(t, w, "Cisco QA")

	_ = update(t, w, "enter")

	if name := w.steps[w.current].Name(); name != "clients" {
		t.Fatalf("after commit, current = %q, want clients", name)
	}
	got, ok := w.cfg.Clients["ac-qa"]
	if !ok {
		t.Fatalf("cfg.Clients[ac-qa] missing after commit")
	}
	if got.RunBy != config.RunByUser || got.Type != config.TypeTunnel {
		t.Errorf("run_by/type = %s/%s, want user/tunnel", got.RunBy, got.Type)
	}
	if got.Adapter != "Cisco QA" {
		t.Errorf("adapter = %q, want %q", got.Adapter, "Cisco QA")
	}
	if got.WaitForUp != 60*time.Second {
		t.Errorf("wait_for_up = %s, want 60s (from preset Template)", got.WaitForUp)
	}
	if !strings.Contains(got.Hint, "Cisco AnyConnect") {
		t.Errorf("hint should have been pre-filled from Template; got %q", got.Hint)
	}
}

func TestPresetForm_HappyAddV2rayN_DefaultPort(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	pf := openPreset(t, w, "v2rayn")

	focusKind(t, w, pf, ffName)
	for i := 0; i < 40; i++ {
		_ = update(t, w, "backspace")
	}
	typeInto(t, w, "v2rn")

	// Port field should already be pre-filled from DefaultPort=10808; don't
	// touch it. Advance through the form and commit.
	_ = update(t, w, "enter")

	if name := w.steps[w.current].Name(); name != "clients" {
		t.Fatalf("after commit, current = %q, want clients", name)
	}
	got := w.cfg.Clients["v2rn"]
	if got.Port != 10808 {
		t.Errorf("port = %d, want 10808 (preset default preserved)", got.Port)
	}
	if got.Type != config.TypeProxy {
		t.Errorf("type = %q, want proxy", got.Type)
	}
}

// ---- validation ----

func TestPresetForm_NameRequiredAndMustMatchRegex(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	pf := openPreset(t, w, "anyconnect")

	focusKind(t, w, pf, ffName)
	for i := 0; i < 40; i++ {
		_ = update(t, w, "backspace")
	}
	focusKind(t, w, pf, ffAdapter)
	for i := 0; i < 40; i++ {
		_ = update(t, w, "backspace")
	}
	typeInto(t, w, "X")
	_ = update(t, w, "enter")

	if pf.err == "" {
		t.Error("empty name should produce a validation error")
	}
	if name := w.steps[w.current].Name(); name != "presetForm" {
		t.Errorf("failed commit should keep user on presetForm; got %q", name)
	}

	// Now type an uppercase name — must fail the regex.
	focusKind(t, w, pf, ffName)
	typeInto(t, w, "BAD-Name")
	_ = update(t, w, "enter")
	if pf.err == "" {
		t.Error("uppercase in name should produce a validation error")
	}
}

func TestPresetForm_DuplicateNameRejected(t *testing.T) {
	cfg := multiClientCfg() // already has ac-corp, karing, ov-home
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	pf := openPreset(t, w, "openvpn-gui")

	focusKind(t, w, pf, ffName)
	for i := 0; i < 40; i++ {
		_ = update(t, w, "backspace")
	}
	typeInto(t, w, "ac-corp") // collides
	focusKind(t, w, pf, ffAdapter)
	for i := 0; i < 40; i++ {
		_ = update(t, w, "backspace")
	}
	typeInto(t, w, "Some OVPN")
	_ = update(t, w, "enter")

	if pf.err == "" {
		t.Error("duplicate name should fail validation")
	}
	// Ensure the existing client wasn't clobbered.
	existing := cfg.Clients["ac-corp"]
	if existing.RunBy != config.RunByUser || existing.Adapter != "Cisco AnyConnect" {
		t.Errorf("duplicate-name commit must not overwrite existing client; got %+v", existing)
	}
}

func TestPresetForm_InvalidPortRejected(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	pf := openPreset(t, w, "v2rayn")

	focusKind(t, w, pf, ffPort)
	for i := 0; i < 20; i++ {
		_ = update(t, w, "backspace")
	}
	typeInto(t, w, "abc")
	_ = update(t, w, "enter")
	if pf.err == "" {
		t.Error("non-numeric port should fail validation")
	}
}

// ---- edit round-trip ----

func TestPresetForm_EditRoundTripPreservesSpec(t *testing.T) {
	cfg := multiClientCfg()
	// Snapshot ac-corp before editing.
	before := cfg.Clients["ac-corp"]
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	advanceToClients(t, w)
	_ = update(t, w, "e") // focus=0 alphabetically → ac-corp
	if name := w.steps[w.current].Name(); name != "presetForm" {
		t.Fatalf("[e] should open presetForm in edit mode; got %q", name)
	}
	pf := w.steps[w.current].(*presetFormStep)
	if pf.originalName != "ac-corp" {
		t.Fatalf("originalName = %q, want ac-corp", pf.originalName)
	}
	// Commit without editing anything.
	_ = update(t, w, "enter")
	if name := w.steps[w.current].Name(); name != "clients" {
		t.Fatalf("after commit, current = %q, want clients", name)
	}
	after := cfg.Clients["ac-corp"]
	if !reflect.DeepEqual(before, after) {
		t.Errorf("edit round-trip must preserve ClientSpec exactly.\nbefore: %+v\nafter:  %+v", before, after)
	}
}

func TestPresetForm_EditRenamePropagatesIntoProfiles(t *testing.T) {
	cfg := multiClientCfg()
	cfg.Profiles = map[string][]string{
		"corp": {"ac-corp"},
		"mix":  {"ac-corp", "karing"},
	}
	cfg.DefaultProfile = "corp"
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	advanceToClients(t, w)
	_ = update(t, w, "e")
	pf := w.steps[w.current].(*presetFormStep)
	pf.ensurePrimed(w)
	focusKind(t, w, pf, ffName)
	for i := 0; i < 20; i++ {
		_ = update(t, w, "backspace")
	}
	typeInto(t, w, "ac-hq")
	_ = update(t, w, "enter")

	if _, stillThere := cfg.Clients["ac-corp"]; stillThere {
		t.Error("rename should delete the old key")
	}
	if _, ok := cfg.Clients["ac-hq"]; !ok {
		t.Fatal("rename should create the new key")
	}
	if got := cfg.Profiles["corp"]; !reflect.DeepEqual(got, []string{"ac-hq"}) {
		t.Errorf("profiles[corp] = %v, want [ac-hq]", got)
	}
	if got := cfg.Profiles["mix"]; !reflect.DeepEqual(got, []string{"ac-hq", "karing"}) {
		t.Errorf("profiles[mix] = %v, want [ac-hq, karing]", got)
	}
}

// ---- discovery wiring ----

func TestPresetForm_MasterPathPrefillFromFindBinaries(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	sys := stubSystem()
	sys.FindBinaries = func() map[string]discover.Binary {
		return map[string]discover.Binary{
			discover.BinOpenVPN: {Kind: discover.BinOpenVPN, Path: `C:\Tools\openvpn.exe`},
		}
	}
	w.sys = sys
	pf := openPreset(t, w, "openvpn-cli")
	var pathField *formField
	for _, f := range pf.fields {
		if f.kind == ffPath {
			pathField = f
			break
		}
	}
	if pathField == nil {
		t.Fatal("openvpn-cli preset should have a Path field")
	}
	if pathField.text.input.Value() != `C:\Tools\openvpn.exe` {
		t.Errorf("Path field not prefilled from FindBinaries; got %q", pathField.text.input.Value())
	}
}

func TestPresetForm_AdapterHintsFilteredByAdapterKinds(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "Ethernet", Kind: discover.KindPhysical},
			{Name: "VPN Pilot (sing-box-tun)", Kind: discover.KindWinTun},
			{Name: "Cisco AnyConnect Secure Mobility Client", Kind: discover.KindAnyConnect},
			{Name: "Local Area Connection", Kind: discover.KindPhysical},
		}
	}
	w.sys = sys
	// anyconnect preset filters by KindAnyConnect.
	pf := openPreset(t, w, "anyconnect")
	var adapter *formField
	for _, f := range pf.fields {
		if f.kind == ffAdapter {
			adapter = f
			break
		}
	}
	if adapter == nil {
		t.Fatal("anyconnect preset should expose an adapter field")
	}
	if len(adapter.hints) != 1 || adapter.hints[0] != "Cisco AnyConnect Secure Mobility Client" {
		t.Errorf("hints should be filtered to AnyConnect adapters only; got %v", adapter.hints)
	}
}

func TestPresetForm_PortHintsSurfaceDefault(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	// No listening ports at all — default-port hint should still be present.
	pf := openPreset(t, w, "v2rayn")
	var port *formField
	for _, f := range pf.fields {
		if f.kind == ffPort {
			port = f
			break
		}
	}
	if port == nil {
		t.Fatal("v2rayn preset should expose a port field")
	}
	found := false
	for _, h := range port.hints {
		if strings.Contains(h, "10808") && strings.Contains(h, "preset default") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("port hints missing default-port marker; got %v", port.hints)
	}
}

// ---- cancel ----

func TestPresetForm_EscReturnsToClientsWithoutMutation(t *testing.T) {
	cfg := multiClientCfg()
	snapshot := len(cfg.Clients)
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	pf := openPreset(t, w, "karing")
	// Type garbage to prove we don't accidentally commit.
	focusKind(t, w, pf, ffName)
	typeInto(t, w, "garbage")
	cmd := update(t, w, "esc")
	if cmd != nil {
		t.Errorf("esc from presetForm should not emit a cmd (no DoneMsg); got %T", cmd())
	}
	if name := w.steps[w.current].Name(); name != "clients" {
		t.Errorf("esc should return to clients; got %q", name)
	}
	if len(cfg.Clients) != snapshot {
		t.Errorf("esc must not mutate cfg.Clients; len=%d, was %d", len(cfg.Clients), snapshot)
	}
}

// ---- navigation ----

func TestPresetForm_TabWrapsFocus(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	pf := openPreset(t, w, "anyconnect")
	total := len(pf.fields)
	if total < 2 {
		t.Fatalf("preset should have >=2 fields, got %d", total)
	}
	start := pf.focus
	for i := 0; i < total; i++ {
		_ = update(t, w, "tab")
	}
	if pf.focus != start {
		t.Errorf("tab %d times should wrap back to start %d; got %d", total, start, pf.focus)
	}
	_ = update(t, w, "shift+tab")
	want := (start - 1 + total) % total
	if pf.focus != want {
		t.Errorf("shift+tab from %d should land on %d; got %d", start, want, pf.focus)
	}
}
