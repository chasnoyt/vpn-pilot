package wizard

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
)

// openCustom advances the wizard to the custom-client form in add mode ([c] in
// picker). Callers that need a tailored System must set w.sys before calling —
// openCustom only installs stubSystem when w.sys is zero-valued or still wired to live discovery.
func openCustom(t *testing.T, w *Model) *customClientStep {
	t.Helper()
	if shouldInstallStubSystem(w.sys) {
		w.sys = stubSystem()
	}
	advanceToClients(t, w)
	_ = update(t, w, "a") // open picker
	_ = update(t, w, "c") // [c] → openCustomForm("") → customClient step
	cf, ok := w.steps[w.current].(*customClientStep)
	if !ok {
		t.Fatalf("expected current step to be customClient, got %T", w.steps[w.current])
	}
	cf.ensurePrimed(w)
	return cf
}

// focusCustomKind moves field focus to the first field of the given kind.
func focusCustomKind(t *testing.T, w *Model, cf *customClientStep, kind customFieldKind) {
	t.Helper()
	target := -1
	for i, f := range cf.fields {
		if f.kind == kind {
			target = i
			break
		}
	}
	if target < 0 {
		t.Fatalf("no field with kind=%d in custom form", kind)
	}
	for cf.focus != target {
		_ = update(t, w, "tab")
	}
}

// ---- happy-path add ----

// TestCustomForm_AddProxyMasterClient is the core C5.5 scenario: adding a
// proxy/master client that doesn't appear in the preset catalog.
func TestCustomForm_AddProxyMasterClient(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)

	// Set name.
	focusCustomKind(t, w, cf, cfName)
	typeInto(t, w, "my-socks")

	// Cycle run_by from user (default) to master.
	focusCustomKind(t, w, cf, cfMode)
	_ = update(t, w, "right") // user -> master

	// Cycle type from tunnel (default) → proxy.
	focusCustomKind(t, w, cf, cfType)
	_ = update(t, w, "right") // tunnel → proxy

	// Set port.
	focusCustomKind(t, w, cf, cfPort)
	typeInto(t, w, "1080")

	// Set path (required for run_by=master).
	focusCustomKind(t, w, cf, cfPath)
	typeInto(t, w, `C:\socks\socks5.exe`)

	_ = update(t, w, "enter")

	if name := w.steps[w.current].Name(); name != "clients" {
		t.Fatalf("after commit, current = %q, want clients", name)
	}
	got, ok := w.cfg.Clients["my-socks"]
	if !ok {
		t.Fatal("my-socks not in cfg.Clients after commit")
	}
	if got.RunBy != config.RunByMaster {
		t.Errorf("run_by = %q, want master", got.RunBy)
	}
	if got.Type != config.TypeProxy {
		t.Errorf("type = %q, want proxy", got.Type)
	}
	if got.Port != 1080 {
		t.Errorf("port = %d, want 1080", got.Port)
	}
	if got.Path != `C:\socks\socks5.exe` {
		t.Errorf("path = %q, want C:\\socks\\socks5.exe", got.Path)
	}
}

func TestCustomForm_AddUserTunnelClient(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)

	focusCustomKind(t, w, cf, cfName)
	typeInto(t, w, "myvpn")

	// run_by defaults to user, type defaults to tunnel — no cycling needed.
	focusCustomKind(t, w, cf, cfAdapter)
	typeInto(t, w, "My VPN Adapter")

	_ = update(t, w, "enter")

	got := w.cfg.Clients["myvpn"]
	if got.RunBy != config.RunByUser {
		t.Errorf("run_by = %q, want user", got.RunBy)
	}
	if got.Type != config.TypeTunnel {
		t.Errorf("type = %q, want tunnel", got.Type)
	}
	if got.Adapter != "My VPN Adapter" {
		t.Errorf("adapter = %q, want My VPN Adapter", got.Adapter)
	}
}

func TestCustomForm_AddClientCapturesDiagnosticKind(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)

	focusCustomKind(t, w, cf, cfName)
	typeInto(t, w, "myproxy")

	focusCustomKind(t, w, cf, cfType)
	_ = update(t, w, "right") // tunnel -> proxy

	focusCustomKind(t, w, cf, cfKind)
	cf.fields[fieldIdxByKind(cf, cfKind)].text.input.SetValue("")
	typeInto(t, w, "hiddify")

	focusCustomKind(t, w, cf, cfPort)
	typeInto(t, w, "2334")

	_ = update(t, w, "enter")

	got := w.cfg.Clients["myproxy"]
	if got.Kind != config.KindHiddify {
		t.Errorf("kind = %q, want hiddify", got.Kind)
	}
	if got.Type != config.TypeProxy {
		t.Errorf("type = %q, want proxy", got.Type)
	}
}

// ---- edit round-trip ----

// TestCustomForm_EditUnrecognisedClient opens a run_by=cli client (no preset
// covers it) in edit mode via openCustomForm, commits without changes, and
// verifies the spec round-trips safely.
func TestCustomForm_EditUnrecognisedClient(t *testing.T) {
	cfg := testCfg()
	cfg.Clients["cli-vpn"] = config.ClientSpec{
		RunBy:           config.RunByCLI,
		Type:            config.TypeTunnel,
		CLI:             "vpn.exe",
		ConnectArgs:     []string{"connect", "corp"},
		DisconnectArgs:  []string{"disconnect"},
		Adapter:         "Corp VPN Adapter",
		WaitForUp:       20 * time.Second,
		ShutdownTimeout: 5 * time.Second,
	}
	before := cfg.Clients["cli-vpn"]
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	// Mimic what clientsStep does when [e] is pressed on an unmatched client.
	w.openCustomForm("cli-vpn")
	cf, ok := w.steps[w.current].(*customClientStep)
	if !ok {
		t.Fatalf("expected customClient step, got %T", w.steps[w.current])
	}
	cf.ensurePrimed(w)

	// Check pre-fill.
	modeVal := cf.fields[fieldIdxByKind(cf, cfMode)].value()
	if modeVal != config.RunByCLI {
		t.Errorf("run_by pre-fill = %q, want cli", modeVal)
	}
	connVal := cf.fields[fieldIdxByKind(cf, cfConnectArgs)].value()
	if connVal != "connect,corp" {
		t.Errorf("connect_args pre-fill = %q, want connect,corp", connVal)
	}

	// Commit without editing anything.
	_ = update(t, w, "enter")

	if name := w.steps[w.current].Name(); name != "clients" {
		t.Fatalf("after commit, current = %q, want clients", name)
	}
	after := cfg.Clients["cli-vpn"]
	if after.RunBy != before.RunBy || after.Type != before.Type ||
		after.CLI != before.CLI || after.Adapter != before.Adapter ||
		after.WaitForUp != before.WaitForUp || after.ShutdownTimeout != before.ShutdownTimeout {
		t.Errorf("edit round-trip mutated spec.\nbefore: %+v\nafter:  %+v", before, after)
	}
}

// fieldIdxByKind returns the index of the first field with the given kind in
// the custom form. Panics if not found — tests should only call it for kinds
// that the form is expected to have.
func fieldIdxByKind(cf *customClientStep, kind customFieldKind) int {
	for i, f := range cf.fields {
		if f.kind == kind {
			return i
		}
	}
	panic("fieldIdxByKind: kind not found")
}

// ---- validation ----

func TestCustomForm_NameRequired(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)
	// Name field starts empty (add mode, no preset default name).
	// Type defaults to tunnel → need adapter.
	focusCustomKind(t, w, cf, cfAdapter)
	typeInto(t, w, "SomeAdapter")
	_ = update(t, w, "enter")
	if cf.err == "" {
		t.Error("empty name should produce a validation error")
	}
	if name := w.steps[w.current].Name(); name != "customClient" {
		t.Errorf("failed commit should stay on customClient; got %q", name)
	}
}

func TestCustomForm_DuplicateNameRejected(t *testing.T) {
	cfg := multiClientCfg() // has ac-corp, karing, ov-home
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)

	focusCustomKind(t, w, cf, cfName)
	typeInto(t, w, "ac-corp") // collides

	focusCustomKind(t, w, cf, cfAdapter)
	typeInto(t, w, "SomeAdapter")

	_ = update(t, w, "enter")
	if cf.err == "" {
		t.Error("duplicate name should fail validation")
	}
	// Existing ac-corp must not be clobbered.
	existing := cfg.Clients["ac-corp"]
	if existing.Adapter != "Cisco AnyConnect" {
		t.Errorf("duplicate-name commit must not overwrite existing client; got %+v", existing)
	}
}

func TestCustomForm_PortRequiredForProxy(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)

	focusCustomKind(t, w, cf, cfName)
	typeInto(t, w, "myproxy")

	// Cycle type to proxy.
	focusCustomKind(t, w, cf, cfType)
	_ = update(t, w, "right") // tunnel → proxy

	// Don't fill port.
	_ = update(t, w, "enter")
	if cf.err == "" {
		t.Error("proxy type without port should fail validation")
	}
}

func TestCustomForm_AdapterRequiredForTunnel(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)

	focusCustomKind(t, w, cf, cfName)
	typeInto(t, w, "mytunnel")
	// type=tunnel is the default; don't provide adapter.
	_ = update(t, w, "enter")
	if cf.err == "" {
		t.Error("tunnel type without adapter should fail validation")
	}
}

func TestCustomForm_InvalidPortRejected(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)

	focusCustomKind(t, w, cf, cfName)
	typeInto(t, w, "myproxy")

	focusCustomKind(t, w, cf, cfType)
	_ = update(t, w, "right") // → proxy

	focusCustomKind(t, w, cf, cfPort)
	typeInto(t, w, "notanumber")

	_ = update(t, w, "enter")
	if cf.err == "" {
		t.Error("non-numeric port should fail validation")
	}
}

// ---- cancel ----

func TestCustomForm_EscReturnsToClientsWithoutMutation(t *testing.T) {
	cfg := multiClientCfg()
	snapshot := len(cfg.Clients)
	w := New(cfg, filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)

	// Type something to prove we don't commit.
	focusCustomKind(t, w, cf, cfName)
	typeInto(t, w, "garbage-name")

	cmd := update(t, w, "esc")
	if cmd != nil {
		t.Errorf("esc from customClient should not emit a cmd; got %T", cmd())
	}
	if name := w.steps[w.current].Name(); name != "clients" {
		t.Errorf("esc should return to clients; got %q", name)
	}
	if len(cfg.Clients) != snapshot {
		t.Errorf("esc must not mutate cfg.Clients; len=%d, was %d", len(cfg.Clients), snapshot)
	}
}

// ---- navigation ----

func TestCustomForm_TabWrapsFocus(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)
	total := len(cf.fields)
	if total < 2 {
		t.Fatalf("custom form should have >=2 fields, got %d", total)
	}
	start := cf.focus
	for i := 0; i < total; i++ {
		_ = update(t, w, "tab")
	}
	if cf.focus != start {
		t.Errorf("tab %d times should wrap back to start %d; got %d", total, start, cf.focus)
	}
}

func TestCustomForm_SelectCyclesForwardAndBack(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	cf := openCustom(t, w)

	focusCustomKind(t, w, cf, cfMode)
	// Default is user (index 0).
	if got := cf.fields[fieldIdxByKind(cf, cfMode)].value(); got != config.RunByUser {
		t.Fatalf("initial run_by = %q, want user", got)
	}
	_ = update(t, w, "right") // user -> master
	if got := cf.fields[fieldIdxByKind(cf, cfMode)].value(); got != config.RunByMaster {
		t.Errorf("after right, run_by = %q, want master", got)
	}
	_ = update(t, w, "right") // master -> cli
	_ = update(t, w, "right") // cli -> user (wrap)
	if got := cf.fields[fieldIdxByKind(cf, cfMode)].value(); got != config.RunByUser {
		t.Errorf("after wrap, run_by = %q, want user", got)
	}
	_ = update(t, w, "left") // user -> cli (back wrap)
	if got := cf.fields[fieldIdxByKind(cf, cfMode)].value(); got != config.RunByCLI {
		t.Errorf("after left-wrap, run_by = %q, want cli", got)
	}
}

// TestCustomForm_ViewNonEmpty ensures the step renders without panic.
func TestCustomForm_ViewNonEmpty(t *testing.T) {
	w := New(testCfg(), filepath.Join(t.TempDir(), "config.yaml"))
	w.sys = stubSystem()
	w.width, w.height = 100, 40
	w.openCustomForm("")
	if v := w.RenderString(); !strings.Contains(v, "custom") {
		t.Errorf("customClient view should mention 'custom'; got:\n%s", v)
	}
}
