package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeYAML drops a YAML document into a temp file and returns the path.
func writeYAML(t *testing.T, body string) string {
	t.Helper()
	tmp, err := os.CreateTemp(t.TempDir(), "*.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.WriteString(body); err != nil {
		t.Fatal(err)
	}
	tmp.Close()
	return tmp.Name()
}

// writeJSON drops a JSON document into a temp file and returns the path
// with forward slashes (so it embeds cleanly into double-quoted YAML on
// Windows). Used by manual-mode tests where validate() requires
// singbox.config to exist.
func writeJSON(t *testing.T, body string) string {
	t.Helper()
	tmp, err := os.CreateTemp(t.TempDir(), "*.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tmp.WriteString(body); err != nil {
		t.Fatal(err)
	}
	tmp.Close()
	return filepath.ToSlash(tmp.Name())
}

// execPath returns a filesystem path that passes os.Stat — used as a stand-in
// for singbox.path so validation succeeds without a real sing-box binary.
func execPath(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skip("cannot determine test executable path")
	}
	return filepath.ToSlash(exe)
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDefaults_NonZero(t *testing.T) {
	d := defaults()

	if d.Supervisor.ShutdownTimeout == 0 {
		t.Error("ShutdownTimeout should have a default")
	}
	if d.Supervisor.MaxRestarts == 0 {
		t.Error("MaxRestarts should have a default")
	}
	if d.Supervisor.RestartWindow == 0 {
		t.Error("RestartWindow should have a default")
	}
	if d.Logging.File == "" {
		t.Error("Logging.File should have a default")
	}
	if d.Logging.MaxSizeMB == 0 {
		t.Error("Logging.MaxSizeMB should have a default")
	}
	if d.Logging.MaxBackups <= 0 {
		t.Errorf("Logging.MaxBackups = %d, want a positive default (retain rotated logs for incident forensics)", d.Logging.MaxBackups)
	}
}

func TestApplyDefaults_EgressBridgeFillsWhenEnabled(t *testing.T) {
	c := &Config{SingBox: SingBox{ConfigMode: SingBoxConfigModeAuto}, EgressBridge: EgressBridge{Enabled: true}}
	applyDefaults(c)
	if !c.EgressBridge.IsEnabled() {
		t.Fatal("enabled bridge with filled defaults should be IsEnabled")
	}
	if c.EgressBridge.Listen == "" || c.EgressBridge.Upstream == "" || c.EgressBridge.HoldTimeout <= 0 {
		t.Fatalf("defaults not filled: %+v", c.EgressBridge)
	}
}

func TestEgressBridge_IsEnabledGating(t *testing.T) {
	cases := []struct {
		name string
		eb   EgressBridge
		want bool
	}{
		{"disabled", EgressBridge{Enabled: false, Listen: "x", Upstream: "y"}, false},
		{"no listen", EgressBridge{Enabled: true, Listen: "", Upstream: "y"}, false},
		{"no upstream", EgressBridge{Enabled: true, Listen: "x", Upstream: ""}, false},
		{"complete", EgressBridge{Enabled: true, Listen: "x", Upstream: "y"}, true},
	}
	for _, tc := range cases {
		if got := tc.eb.IsEnabled(); got != tc.want {
			t.Errorf("%s: IsEnabled = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestApplyDefaults_AutoFillsTUNInterfaceAndEffectivePath(t *testing.T) {
	c := &Config{SingBox: SingBox{ConfigMode: SingBoxConfigModeAuto}}
	applyDefaults(c)

	if c.SingBox.EffectivePath != DefaultEffectivePath {
		t.Errorf("EffectivePath = %q, want default %q", c.SingBox.EffectivePath, DefaultEffectivePath)
	}
	if c.SingBox.TUNInterface != DefaultTUNInterface {
		t.Errorf("TUNInterface = %q, want default %q", c.SingBox.TUNInterface, DefaultTUNInterface)
	}
	if c.SingBox.Cleanup != CleanupAuto {
		t.Errorf("Cleanup = %q, want %q", c.SingBox.Cleanup, CleanupAuto)
	}
	if c.SingBox.PacketLogPolicy != PacketLogDrop {
		t.Errorf("PacketLogPolicy = %q, want %q", c.SingBox.PacketLogPolicy, PacketLogDrop)
	}
	if c.SingBox.DNSLogPolicy != DNSLogDrop {
		t.Errorf("DNSLogPolicy = %q, want %q", c.SingBox.DNSLogPolicy, DNSLogDrop)
	}
	if c.SingBox.TUNStrictRoute == nil || !*c.SingBox.TUNStrictRoute {
		t.Fatalf("TUNStrictRoute = %v, want default true", c.SingBox.TUNStrictRoute)
	}
}

func TestApplyDefaults_EgressAudit(t *testing.T) {
	c := &Config{Security: Security{EgressAudit: EgressAudit{Enabled: true}}}
	applyDefaults(c)

	if c.Security.EgressAudit.Mode != EgressAuditModeLearn {
		t.Errorf("EgressAudit.Mode = %q, want %q", c.Security.EgressAudit.Mode, EgressAuditModeLearn)
	}
	if c.Security.EgressAudit.Interval != 30*time.Second {
		t.Errorf("EgressAudit.Interval = %s, want 30s", c.Security.EgressAudit.Interval)
	}
	if c.Security.EgressAudit.Timeout != 3*time.Second {
		t.Errorf("EgressAudit.Timeout = %s, want 3s", c.Security.EgressAudit.Timeout)
	}
}

func TestApplyDefaults_ManualDoesNotInventTUNInterface(t *testing.T) {
	c := &Config{SingBox: SingBox{ConfigMode: SingBoxConfigModeManual}}
	applyDefaults(c)

	if c.SingBox.TUNInterface != "" {
		t.Errorf("manual should not get a default TUN interface, got %q", c.SingBox.TUNInterface)
	}
	if c.SingBox.EffectivePath != "" {
		t.Errorf("manual should not get a default effective_path, got %q", c.SingBox.EffectivePath)
	}
	if c.SingBox.Cleanup != CleanupAuto {
		t.Errorf("Cleanup default should still apply in manual, got %q", c.SingBox.Cleanup)
	}
}

func TestApplyDefaults_AutoDetectsBundledSingBox(t *testing.T) {
	dir := t.TempDir()
	bundled := filepath.Join(dir, "sing-box", "sing-box.exe")
	if err := os.MkdirAll(filepath.Dir(bundled), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundled, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}

	prev := bundledSingBoxCandidatesFn
	bundledSingBoxCandidatesFn = func() []string { return []string{bundled} }
	t.Cleanup(func() { bundledSingBoxCandidatesFn = prev })

	c := &Config{}
	applyDefaults(c)
	if c.SingBox.Path != bundled {
		t.Errorf("SingBox.Path = %q, want bundled %q", c.SingBox.Path, bundled)
	}
}

func TestApplyDefaults_NoBundledUsesFirstCandidate(t *testing.T) {
	// When the binary doesn't exist yet, applyDefaults fills in the expected
	// install location (first candidate) so the field is non-empty. Doctor
	// reports the missing file; validate() only checks structural completeness.
	expected := filepath.Join(t.TempDir(), "sing-box", "sing-box.exe") // does not exist
	prev := bundledSingBoxCandidatesFn
	bundledSingBoxCandidatesFn = func() []string { return []string{expected} }
	t.Cleanup(func() { bundledSingBoxCandidatesFn = prev })

	c := &Config{}
	applyDefaults(c)
	if c.SingBox.Path != expected {
		t.Errorf("SingBox.Path = %q, want first candidate %q", c.SingBox.Path, expected)
	}
}

func TestApplyDefaults_ExplicitPathBeatsBundled(t *testing.T) {
	dir := t.TempDir()
	bundled := filepath.Join(dir, "sing-box", "sing-box.exe")
	if err := os.MkdirAll(filepath.Dir(bundled), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bundled, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}

	prev := bundledSingBoxCandidatesFn
	bundledSingBoxCandidatesFn = func() []string { return []string{bundled} }
	t.Cleanup(func() { bundledSingBoxCandidatesFn = prev })

	c := &Config{SingBox: SingBox{Path: "/custom/sing-box.exe"}}
	applyDefaults(c)
	if c.SingBox.Path != "/custom/sing-box.exe" {
		t.Errorf("SingBox.Path was overwritten: got %q", c.SingBox.Path)
	}
}

func TestIsBundledSingBoxPath(t *testing.T) {
	dir := t.TempDir()
	bundled := filepath.Join(dir, "sing-box", "sing-box.exe")
	prev := bundledSingBoxCandidatesFn
	bundledSingBoxCandidatesFn = func() []string { return []string{bundled} }
	t.Cleanup(func() { bundledSingBoxCandidatesFn = prev })

	if !IsBundledSingBoxPath(bundled) {
		t.Errorf("bundled path not recognised: %q", bundled)
	}
	// Case-folded equality (the field on Windows is typed case-insensitively).
	if !IsBundledSingBoxPath(strings.ToUpper(bundled)) {
		t.Errorf("case-variant bundled path not recognised: %q", strings.ToUpper(bundled))
	}
	if IsBundledSingBoxPath("/totally/unrelated/sing-box.exe") {
		t.Error("unrelated path reported as bundled")
	}
	if IsBundledSingBoxPath("") {
		t.Error("empty path reported as bundled")
	}
}

func TestApplyDefaults_DoesNotOverwriteExisting(t *testing.T) {
	custom := &Config{
		SingBox: SingBox{
			ConfigMode:      SingBoxConfigModeAuto,
			EffectivePath:   "/custom/effective.json",
			TUNInterface:    "custom-tun",
			TUNStrictRoute:  BoolPtr(false),
			TUNRouteAddress: []string{"10.0.0.0/8"},
			Cleanup:         CleanupOff,
			LogLevel:        SingBoxLogWarn,
			PacketLogPolicy: PacketLogDrop,
			DNSLogPolicy:    DNSLogPass,
		},
		Supervisor: Supervisor{
			ShutdownTimeout: 99 * time.Second,
			MaxRestarts:     42,
			RestartWindow:   99 * time.Minute,
		},
		Logging: Logging{
			// Use a path that is absolute on both POSIX and Windows so the
			// B70 absolutize step in applyDefaults leaves it untouched.
			File:       `C:\custom\path.log`,
			MaxSizeMB:  999,
			MaxBackups: 77,
		},
	}
	applyDefaults(custom)

	if custom.Supervisor.ShutdownTimeout != 99*time.Second {
		t.Errorf("ShutdownTimeout was overwritten: got %v", custom.Supervisor.ShutdownTimeout)
	}
	if custom.Supervisor.MaxRestarts != 42 {
		t.Errorf("MaxRestarts was overwritten: got %d", custom.Supervisor.MaxRestarts)
	}
	if custom.Supervisor.RestartWindow != 99*time.Minute {
		t.Errorf("RestartWindow was overwritten: got %v", custom.Supervisor.RestartWindow)
	}
	if custom.SingBox.TUNInterface != "custom-tun" {
		t.Errorf("SingBox.TUNInterface was overwritten: got %q", custom.SingBox.TUNInterface)
	}
	if custom.SingBox.EffectivePath != "/custom/effective.json" {
		t.Errorf("SingBox.EffectivePath was overwritten: got %q", custom.SingBox.EffectivePath)
	}
	if custom.SingBox.TUNStrictRoute == nil || *custom.SingBox.TUNStrictRoute {
		t.Errorf("SingBox.TUNStrictRoute was overwritten: got %v", custom.SingBox.TUNStrictRoute)
	}
	if !sameStrings(custom.SingBox.TUNRouteAddress, []string{"10.0.0.0/8"}) {
		t.Errorf("SingBox.TUNRouteAddress was overwritten: got %v", custom.SingBox.TUNRouteAddress)
	}
	if custom.SingBox.Cleanup != CleanupOff {
		t.Errorf("SingBox.Cleanup was overwritten: got %q", custom.SingBox.Cleanup)
	}
	if custom.SingBox.LogLevel != SingBoxLogWarn {
		t.Errorf("SingBox.LogLevel was overwritten: got %q", custom.SingBox.LogLevel)
	}
	if custom.SingBox.PacketLogPolicy != PacketLogDrop {
		t.Errorf("SingBox.PacketLogPolicy was overwritten: got %q", custom.SingBox.PacketLogPolicy)
	}
	if custom.SingBox.DNSLogPolicy != DNSLogPass {
		t.Errorf("SingBox.DNSLogPolicy was overwritten: got %q", custom.SingBox.DNSLogPolicy)
	}
	if custom.Logging.File != `C:\custom\path.log` {
		t.Errorf("Logging.File was overwritten: got %q", custom.Logging.File)
	}
	if custom.Logging.MaxSizeMB != 999 {
		t.Errorf("MaxSizeMB was overwritten: got %d", custom.Logging.MaxSizeMB)
	}
	if custom.Logging.MaxBackups != 77 {
		t.Errorf("MaxBackups was overwritten: got %d", custom.Logging.MaxBackups)
	}
}

func TestLoad_ValidMinimalAutoYAML(t *testing.T) {
	exe := execPath(t)
	yaml := "singbox:\n  path: \"" + exe + "\"\n  config_mode: auto\n"
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if cfg.SingBox.ConfigMode != SingBoxConfigModeAuto {
		t.Errorf("ConfigMode = %q, want auto", cfg.SingBox.ConfigMode)
	}
	if cfg.SingBox.EffectivePath != DefaultEffectivePath {
		t.Errorf("EffectivePath = %q, want default", cfg.SingBox.EffectivePath)
	}
	if cfg.SingBox.PacketLogPolicy != PacketLogDrop {
		t.Errorf("PacketLogPolicy = %q, want default drop", cfg.SingBox.PacketLogPolicy)
	}
	if cfg.SingBox.DNSLogPolicy != DNSLogDrop {
		t.Errorf("DNSLogPolicy = %q, want default drop", cfg.SingBox.DNSLogPolicy)
	}
	if cfg.SingBox.TUNInterface != DefaultTUNInterface {
		t.Errorf("TUNInterface = %q, want default", cfg.SingBox.TUNInterface)
	}
	if cfg.SingBox.Cleanup != CleanupAuto {
		t.Errorf("Cleanup = %q, want auto", cfg.SingBox.Cleanup)
	}
	if cfg.Supervisor.MaxRestarts == 0 {
		t.Error("MaxRestarts default not applied after Load")
	}
	if cfg.SingBox.TUNStrictRoute == nil || !*cfg.SingBox.TUNStrictRoute {
		t.Errorf("existing auto config should default unset tun_strict_route to true, got %v", cfg.SingBox.TUNStrictRoute)
	}
	if cfg.SingBox.TUNRouteAddress != nil {
		t.Errorf("unset tun_route_address should stay nil for generator default, got %v", cfg.SingBox.TUNRouteAddress)
	}
	if cfg.Routing.AutoBootstrap {
		t.Error("existing auto config should keep routing.auto_bootstrap false unless explicit/first-start")
	}
}

func TestLoad_AutoParsesStrictRouteAndAutoBootstrap(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  tun_strict_route: true
routing:
  auto_bootstrap: true
`
	cfg, _, err := Load(writeYAML(t, yaml))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.TUNStrictRoute == nil || !*cfg.SingBox.TUNStrictRoute {
		t.Fatalf("TUNStrictRoute = %v, want true", cfg.SingBox.TUNStrictRoute)
	}
	if !cfg.Routing.AutoBootstrap {
		t.Fatal("Routing.AutoBootstrap = false, want true")
	}
}

func TestLoad_AutoPreservesStrictRouteFalse(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  tun_strict_route: false
`
	cfg, _, err := Load(writeYAML(t, yaml))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.TUNStrictRoute == nil || *cfg.SingBox.TUNStrictRoute {
		t.Fatalf("TUNStrictRoute = %v, want false", cfg.SingBox.TUNStrictRoute)
	}
}

func TestLoad_AutoParsesTUNRouteAddress(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  tun_route_address:
    - "0.0.0.0/1"
    - "128.0.0.0/1"
`
	cfg, _, err := Load(writeYAML(t, yaml))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if !sameStrings(cfg.SingBox.TUNRouteAddress, []string{"0.0.0.0/1", "128.0.0.0/1"}) {
		t.Fatalf("TUNRouteAddress = %v, want IPv4 split default", cfg.SingBox.TUNRouteAddress)
	}
}

func TestLoad_AutoParsesEmptyTUNRouteAddress(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  tun_route_address: []
`
	cfg, _, err := Load(writeYAML(t, yaml))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.TUNRouteAddress == nil || len(cfg.SingBox.TUNRouteAddress) != 0 {
		t.Fatalf("TUNRouteAddress = %#v, want explicit empty slice", cfg.SingBox.TUNRouteAddress)
	}
}

func TestLoad_SchemaVersionDefaults(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SchemaVersion != CurrentSchemaVersion {
		t.Fatalf("default schema version = %d, want %d", cfg.SchemaVersion, CurrentSchemaVersion)
	}
}

func TestLoad_RouteArbitrationDefaultsPassive(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Supervisor.RouteArbitration != RouteArbitrationPassive {
		t.Fatalf("default route_arbitration = %q, want passive", cfg.Supervisor.RouteArbitration)
	}
	if cfg.Supervisor.AutoStopOnRouteConflict {
		t.Fatal("auto_stop_on_route_conflict default = true, want false")
	}
}

func TestLoad_RouteArbitrationParsesValues(t *testing.T) {
	exe := execPath(t)
	for _, mode := range []string{RouteArbitrationActive, RouteArbitrationPassive, RouteArbitrationDisabled} {
		cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
supervisor:
  route_arbitration: `+mode+`
  auto_stop_on_route_conflict: true
`))
		if err != nil {
			t.Fatalf("Load(%s): %v", mode, err)
		}
		if cfg.Supervisor.RouteArbitration != mode {
			t.Fatalf("route_arbitration = %q, want %q", cfg.Supervisor.RouteArbitration, mode)
		}
		if !cfg.Supervisor.AutoStopOnRouteConflict {
			t.Fatalf("auto_stop_on_route_conflict = %v, want true", cfg.Supervisor.AutoStopOnRouteConflict)
		}
	}
}

func TestLoad_RouteArbitrationRejectsInvalid(t *testing.T) {
	exe := execPath(t)
	_, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
supervisor:
  route_arbitration: bogus
`))
	if err == nil {
		t.Fatal("expected error for invalid supervisor.route_arbitration")
	}
}

func TestLoad_AutoRejectsInvalidTUNRouteAddress(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  tun_route_address: ["not-a-cidr"]
`
	_, _, err := Load(writeYAML(t, yaml))
	if err == nil || !strings.Contains(err.Error(), "singbox.tun_route_address[0]") {
		t.Fatalf("Load error = %v, want tun_route_address CIDR error", err)
	}
}

func TestLoad_ValidManualYAML(t *testing.T) {
	exe := execPath(t)
	json := writeJSON(t, `{"inbounds":[{"type":"tun","interface_name":"VPN Pilot (sing-box-tun)"}]}`)
	yaml := "singbox:\n  path: \"" + exe + "\"\n  config_mode: manual\n  config: \"" + json + "\"\n"
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if cfg.SingBox.ConfigMode != SingBoxConfigModeManual {
		t.Errorf("ConfigMode = %q, want manual", cfg.SingBox.ConfigMode)
	}
	if cfg.SingBox.Config != json {
		t.Errorf("Config = %q, want %q", cfg.SingBox.Config, json)
	}
	if cfg.SingBox.TUNInterface != "" {
		t.Errorf("manual config mode should leave TUNInterface empty, got %q", cfg.SingBox.TUNInterface)
	}
}

func TestLoad_MissingFile(t *testing.T) {
	_, _, err := Load("/nonexistent/path/config.yaml")
	if err == nil {
		t.Error("Load should return error for missing file")
	}
}

func TestLoad_EmptyPathFallsBackToLiteralDefault(t *testing.T) {
	// No candidates at all → DefaultSingBoxPath() returns the literal
	// "./sing-box/sing-box.exe" fallback; Load succeeds; doctor reports the
	// missing file. Validates that an empty YAML path never hard-blocks startup.
	prev := bundledSingBoxCandidatesFn
	bundledSingBoxCandidatesFn = func() []string { return nil }
	t.Cleanup(func() { bundledSingBoxCandidatesFn = prev })

	yaml := "singbox:\n  path: \"\"\n  config_mode: auto\n"
	path := writeYAML(t, yaml)

	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("Load should succeed with empty path (fallback applied): %v", err)
	}
	if cfg.SingBox.Path == "" {
		t.Error("SingBox.Path must not be empty after defaults applied")
	}
}

// TestLoad_MissingSingBoxBinaryDoesNotBlockLoad verifies that a non-existent
// singbox.path does not prevent config.Load from succeeding. The binary may be
// fetched after install; doctor reports the missing file as ERROR so the TUI
// can guide the user without a hard crash on startup.
func TestLoad_MissingSingBoxBinaryDoesNotBlockLoad(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "sing-box", "sing-box.exe") // does not exist
	prev := bundledSingBoxCandidatesFn
	bundledSingBoxCandidatesFn = func() []string { return []string{missing} }
	t.Cleanup(func() { bundledSingBoxCandidatesFn = prev })

	missingSlash := filepath.ToSlash(missing)
	yaml := "singbox:\n  path: \"" + missingSlash + "\"\n  config_mode: auto\n"
	path := writeYAML(t, yaml)

	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("Load should succeed when binary path is set but file absent; got: %v", err)
	}
	// YAML stores forward-slash paths; compare normalised.
	if filepath.ToSlash(cfg.SingBox.Path) != missingSlash {
		t.Errorf("SingBox.Path = %q, want %q", cfg.SingBox.Path, missingSlash)
	}
}

// TestLoad_NoBundledDefaultsToFirstCandidate verifies that when singbox.path
// is empty in the YAML and no bundled binary exists, Load succeeds with the
// path defaulted to the first bundled candidate location.
func TestLoad_NoBundledDefaultsToFirstCandidate(t *testing.T) {
	expected := filepath.Join(t.TempDir(), "sing-box", "sing-box.exe") // does not exist
	prev := bundledSingBoxCandidatesFn
	bundledSingBoxCandidatesFn = func() []string { return []string{expected} }
	t.Cleanup(func() { bundledSingBoxCandidatesFn = prev })

	yaml := "singbox:\n  path: \"\"\n  config_mode: auto\n"
	path := writeYAML(t, yaml)

	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("Load should succeed when binary absent and path defaults applied; got: %v", err)
	}
	if cfg.SingBox.Path != expected {
		t.Errorf("SingBox.Path = %q, want defaulted %q", cfg.SingBox.Path, expected)
	}
}

func TestLoad_BadModeRejected(t *testing.T) {
	exe := execPath(t)
	yaml := "singbox:\n  path: \"" + exe + "\"\n  config_mode: weird\n"
	path := writeYAML(t, yaml)

	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "singbox.config_mode") {
		t.Errorf("expected mode-rejection error, got %v", err)
	}
}

func TestLoad_BadCleanupRejected(t *testing.T) {
	exe := execPath(t)
	yaml := "singbox:\n  path: \"" + exe + "\"\n  config_mode: auto\n  cleanup: maybe\n"
	path := writeYAML(t, yaml)

	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "singbox.cleanup") {
		t.Errorf("expected cleanup-rejection error, got %v", err)
	}
}

func TestLoad_ManualRequiresExistingConfigFile(t *testing.T) {
	exe := execPath(t)
	yaml := "singbox:\n  path: \"" + exe + "\"\n  config_mode: manual\n  config: \"/nope/missing.json\"\n"
	path := writeYAML(t, yaml)

	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "singbox.config") {
		t.Errorf("expected missing-config error, got %v", err)
	}
}

func TestLoad_ManualRejectsRoutingDNSAndOverrides(t *testing.T) {
	exe := execPath(t)
	json := writeJSON(t, `{}`)
	cases := []struct {
		name string
		body string
	}{
		{"routing", "  config: \"" + json + "\"\nrouting:\n  default: direct\n"},
		{"auto_bootstrap", "  config: \"" + json + "\"\nrouting:\n  auto_bootstrap: true\n"},
		{"dns", "  config: \"" + json + "\"\ndns:\n  servers:\n    - {tag: a, address: 1.1.1.1}\n"},
		{"overrides", "  config: \"" + json + "\"\n  overrides:\n    extra_inbounds: [{type: socks}]\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yaml := "singbox:\n  path: \"" + exe + "\"\n  config_mode: manual\n" + tc.body
			path := writeYAML(t, yaml)

			_, _, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), "auto config mode") {
				t.Errorf("expected auto-config-mode error for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestLoad_AutoDetectsManualFromLegacyConfig(t *testing.T) {
	exe := execPath(t)
	json := writeJSON(t, `{}`)
	// no `config_mode` set, but `config:` present -> manual auto-detected.
	yaml := "singbox:\n  path: \"" + exe + "\"\n  config: \"" + json + "\"\n"
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.ConfigMode != SingBoxConfigModeManual {
		t.Errorf("ConfigConfigMode = %q, want auto-detected manual", cfg.SingBox.ConfigMode)
	}
	var found bool
	for _, w := range warnings {
		if strings.Contains(w, "auto-detected manual") {
			found = true
		}
	}
	if !found {
		t.Errorf("expected auto-detect warning, got %v", warnings)
	}
}

func TestLoad_AutoNoConfigDefaults(t *testing.T) {
	exe := execPath(t)
	// no `config_mode`, no `config` → auto with defaults.
	yaml := "singbox:\n  path: \"" + exe + "\"\n"
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.ConfigMode != SingBoxConfigModeAuto {
		t.Errorf("ConfigMode = %q, want default auto", cfg.SingBox.ConfigMode)
	}
	if cfg.SingBox.EffectivePath != DefaultEffectivePath {
		t.Errorf("EffectivePath = %q, want default", cfg.SingBox.EffectivePath)
	}
	if len(warnings) != 0 {
		t.Errorf("default auto should not warn, got %v", warnings)
	}
}

func TestLoad_RejectsRemovedSingBoxMode(t *testing.T) {
	exe := execPath(t)
	cases := []struct {
		name string
		body string
	}{
		{
			name: "managed",
			body: "singbox:\n  path: \"" + exe + "\"\n  mode: managed\n",
		},
		{
			name: "external",
			body: "singbox:\n  path: \"" + exe + "\"\n  mode: external\n  config: ./singbox.config.json\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Load(writeYAML(t, tc.body))
			if err == nil || !strings.Contains(err.Error(), "singbox.mode is no longer supported") {
				t.Fatalf("expected singbox.mode rejection, got %v", err)
			}
		})
	}
}

func TestLoad_ValidClientsAndProfiles(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  ov-home:
    run_by: master
    type: tunnel
    kind: openvpn
    path: "` + exe + `"
    adapter: "OV-Home"
    stop: ctrl_break
  karing:
    run_by: master
    type: proxy
    kind: karing
    path: "` + exe + `"
    port: 7890
  v2rayn-attached:
    run_by: user
    type: proxy
    kind: v2rayn
    port: 10808
  ac-corp:
    run_by: cli
    type: tunnel
    kind: cisco
    cli: "` + exe + `"
    connect_args: ["connect", "Corp"]
    adapter: "Cisco AnyConnect"
profiles:
  home: [ov-home]
  full: [ac-corp, ov-home, karing]
default_profile: home
`
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("unexpected warnings: %v", warnings)
	}
	if len(cfg.Clients) != 4 {
		t.Errorf("expected 4 clients, got %d", len(cfg.Clients))
	}
	if cfg.Clients["karing"].Kind != KindKaring {
		t.Errorf("karing.Kind = %q, want %q", cfg.Clients["karing"].Kind, KindKaring)
	}
}

func TestLoad_DeprecatedClientModeAliasesRunBy(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  v2rayn:
    mode: attach
    type: proxy
    port: 10808
  karing:
    mode: launch
    type: proxy
    path: "` + exe + `"
    port: 7890
  cli-client:
    mode: cli_control
    type: tunnel
    adapter: "VPN"
    cli: "` + exe + `"
    connect_args: ["connect"]
profiles:
  home: [v2rayn, karing, cli-client]
default_profile: home
`
	cfg, warnings, err := Load(writeYAML(t, yaml))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.Clients["v2rayn"].RunBy != RunByUser {
		t.Errorf("attach alias = %q, want %q", cfg.Clients["v2rayn"].RunBy, RunByUser)
	}
	if cfg.Clients["karing"].RunBy != RunByMaster {
		t.Errorf("launch alias = %q, want %q", cfg.Clients["karing"].RunBy, RunByMaster)
	}
	if cfg.Clients["cli-client"].RunBy != RunByCLI {
		t.Errorf("cli_control alias = %q, want %q", cfg.Clients["cli-client"].RunBy, RunByCLI)
	}
	if len(warnings) < 3 {
		t.Fatalf("expected deprecated mode warnings, got %v", warnings)
	}
}

func TestLoad_ClientRunByConflictsWithDeprecatedMode(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  v2rayn:
    run_by: user
    mode: launch
    type: proxy
    port: 10808
profiles:
  home: [v2rayn]
default_profile: home
`
	_, _, err := Load(writeYAML(t, yaml))
	if err == nil || !strings.Contains(err.Error(), "conflicts with deprecated mode") {
		t.Fatalf("expected run_by/mode conflict, got %v", err)
	}
}

func TestLoad_ProfileReferencesUnknownClient(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  ov-home:
    run_by: master
    type: tunnel
    path: "` + exe + `"
    adapter: "OV-Home"
profiles:
  home: [ov-home, missing-client]
default_profile: home
`
	path := writeYAML(t, yaml)

	_, _, err := Load(path)
	if err == nil {
		t.Fatal("expected error for unknown client reference")
	}
	if !strings.Contains(err.Error(), "missing-client") {
		t.Errorf("error should name the dangling client, got: %v", err)
	}
}

func TestLoad_DefaultProfileNotInProfiles(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  ov-home:
    run_by: master
    type: tunnel
    path: "` + exe + `"
    adapter: "OV-Home"
profiles:
  home: [ov-home]
default_profile: nope
`
	path := writeYAML(t, yaml)

	_, _, err := Load(path)
	if err == nil {
		t.Fatal("expected error when default_profile is missing from profiles")
	}
	if !strings.Contains(err.Error(), "default_profile") {
		t.Errorf("error should mention default_profile, got: %v", err)
	}
}

func TestLoad_ProfilesWithoutClients(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
profiles:
  home: [ov-home]
default_profile: home
`
	path := writeYAML(t, yaml)

	_, _, err := Load(path)
	if err == nil {
		t.Fatal("expected error when profiles are declared without clients")
	}
}

func TestLoad_DefaultProfileRequiredWhenProfilesDeclared(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  ov-home:
    run_by: master
    type: tunnel
    path: "` + exe + `"
    adapter: "OV-Home"
profiles:
  home: [ov-home]
`
	path := writeYAML(t, yaml)

	_, _, err := Load(path)
	if err == nil {
		t.Fatal("expected error when default_profile is empty")
	}
}

func TestValidateClient_RequiredFields(t *testing.T) {
	cases := []struct {
		name    string
		spec    ClientSpec
		wantErr string
	}{
		{"missing run_by", ClientSpec{Type: TypeTunnel, Adapter: "x", Path: "/bin/true"}, "run_by is required"},
		{"unknown run_by", ClientSpec{RunBy: "weird", Type: TypeTunnel, Adapter: "x"}, "unknown run_by"},
		{"missing type", ClientSpec{RunBy: RunByMaster, Path: "/bin/true"}, "type is required"},
		{"unknown type", ClientSpec{RunBy: RunByMaster, Type: "weird", Path: "/bin/true"}, "unknown type"},
		{"unknown color", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 1080, Color: "ultraviolet"}, "unknown color"},
		{"tunnel needs adapter", ClientSpec{RunBy: RunByMaster, Type: TypeTunnel, Path: "/bin/true"}, "adapter is required"},
		{"proxy needs port", ClientSpec{RunBy: RunByMaster, Type: TypeProxy, Path: "/bin/true"}, "port > 0 is required"},
		{"proxy port overflow", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 65536}, "65535"},
		{"launch needs path", ClientSpec{RunBy: RunByMaster, Type: TypeTunnel, Adapter: "x"}, "path is required"},
		{"bad stop", ClientSpec{RunBy: RunByMaster, Type: TypeTunnel, Adapter: "x", Path: "/bin/true", Stop: "hangup"}, "unknown stop"},
		{"cli_control needs cli", ClientSpec{RunBy: RunByCLI, Type: TypeTunnel, Adapter: "x", ConnectArgs: []string{"connect"}}, "cli is required"},
		{"cli_control needs connect_args", ClientSpec{RunBy: RunByCLI, Type: TypeTunnel, Adapter: "x", CLI: "/bin/true"}, "connect_args is required"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validateClient("c", tc.spec)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Errorf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestValidateClient_AcceptsValidSpecs(t *testing.T) {
	cases := []struct {
		name string
		spec ClientSpec
	}{
		{"launch tunnel", ClientSpec{RunBy: RunByMaster, Type: TypeTunnel, Path: "/bin/true", Adapter: "x", Stop: StopCtrlBreak}},
		{"launch proxy kill", ClientSpec{RunBy: RunByMaster, Type: TypeProxy, Path: "/bin/true", Port: 1080, Stop: StopKill}},
		{"attach proxy", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 1080}},
		{"highest proxy port", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 65535}},
		{"attach tunnel", ClientSpec{RunBy: RunByUser, Type: TypeTunnel, Adapter: "x"}},
		{"cli_control tunnel", ClientSpec{RunBy: RunByCLI, Type: TypeTunnel, Adapter: "x", CLI: "/bin/true", ConnectArgs: []string{"connect"}}},
		{"empty kind ok", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 1080, Kind: ""}},
		{"generic kind ok", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 1080, Kind: KindGeneric}},
		{"v2rayn kind ok", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 1080, Kind: KindV2rayN}},
		{"hiddify kind ok", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 2334, Kind: KindHiddify}},
		{"throne kind ok", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 2080, Kind: KindThrone}},
		{"happ kind ok", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 10808, Kind: KindHapp}},
		{"client color ok", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 1080, Color: ClientColorBrightMagenta}},
		{"client color case-fold ok", ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 1080, Color: "BrightBlue"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := validateClient("c", tc.spec); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
}

func TestValidateClient_AdapterWatcherOnProxyWarns(t *testing.T) {
	// Layer-2 check is tunnel-only; setting adapter_watcher=true on a proxy
	// client is a meaningless combination — we warn but don't fail.
	spec := ClientSpec{RunBy: RunByUser, Type: TypeProxy, Port: 1080, AdapterWatcher: true}
	warnings, err := validateClient("p", spec)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "adapter_watcher") {
		t.Errorf("expected adapter_watcher warning, got %v", warnings)
	}
}

func TestValidateClient_AdapterWatcherOnTunnelIsSilent(t *testing.T) {
	spec := ClientSpec{RunBy: RunByUser, Type: TypeTunnel, Adapter: "x", AdapterWatcher: true}
	warnings, err := validateClient("t", spec)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 0 {
		t.Errorf("expected no warnings, got %v", warnings)
	}
}

func TestNormalizeKind_EmptyIsGeneric(t *testing.T) {
	if NormalizeKind("") != KindGeneric {
		t.Errorf("empty kind should normalize to %q, got %q", KindGeneric, NormalizeKind(""))
	}
	if NormalizeKind(KindV2rayN) != KindV2rayN {
		t.Errorf("known kind should pass through, got %q", NormalizeKind(KindV2rayN))
	}
}

// Kind is an extensible diagnostic hint, not a schema discriminator (B122).
func TestValidateClient_UnknownKindUsesType(t *testing.T) {
	for _, tc := range []struct {
		name    string
		spec    ClientSpec
		wantErr string
	}{
		{"proxy", ClientSpec{RunBy: RunByUser, Kind: "future-client", Type: TypeProxy, Port: 1080}, ""},
		{"tunnel", ClientSpec{RunBy: RunByUser, Kind: "future-client", Type: TypeTunnel, Adapter: "vpn"}, ""},
		{"proxy missing port", ClientSpec{RunBy: RunByUser, Kind: "future-client", Type: TypeProxy}, "port > 0"},
		{"tunnel missing adapter", ClientSpec{RunBy: RunByUser, Kind: "future-client", Type: TypeTunnel}, "adapter is required"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := validateClient("client", tc.spec)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("diagnostic hint rejected: %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("error = %v, want %q", err, tc.wantErr)
			}
		})
	}
	if got := NormalizeKind("future-client"); got != KindGeneric {
		t.Fatalf("unknown kind normalized to %q, want generic", got)
	}
	if IsProxySelfTunKind("future-client") {
		t.Fatal("unknown identity must not opt a client into proxy TUN arbitration")
	}
}

func TestLoad_EgressAuditPolicy(t *testing.T) {
	path := writeYAML(t, `
singbox:
  path: "`+execPath(t)+`"
  config_mode: auto
clients:
  karing:
    run_by: master
    type: proxy
    kind: karing
    path: "C:/Karing/karing.exe"
    port: 3067
profiles:
  default: [karing]
default_profile: default
security:
  egress_audit:
    enabled: true
    mode: learn
    clients:
      karing:
        allow:
          - { address: "203.0.113.10", port: 443 }
`)
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	policy := cfg.Security.EgressAudit.Clients["karing"]
	if len(policy.Allow) != 1 || policy.Allow[0].Address != "203.0.113.10" || policy.Allow[0].Port != 443 {
		t.Fatalf("egress allowlist did not load: %#v", policy)
	}
}

func TestLoad_EgressAuditRejectsUnknownClient(t *testing.T) {
	path := writeYAML(t, `
singbox:
  path: "`+execPath(t)+`"
  config_mode: auto
clients:
  karing:
    run_by: master
    type: proxy
    kind: karing
    path: "C:/Karing/karing.exe"
    port: 3067
profiles:
  default: [karing]
default_profile: default
security:
  egress_audit:
    enabled: true
    clients:
      missing:
        allow:
          - { address: "203.0.113.10", port: 443 }
`)
	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "security.egress_audit.clients.missing references unknown client") {
		t.Fatalf("expected unknown security client error, got %v", err)
	}
}

func TestMigrate_SupervisorTUNAdaptersFoldsToTUNInterface(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
supervisor:
  tun_adapters: ["legacy-tun"]
`
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.TUNInterface != "legacy-tun" {
		t.Errorf("TUNInterface = %q, want legacy-tun", cfg.SingBox.TUNInterface)
	}
	if len(cfg.SingBox.TUNAdapters) != 0 {
		t.Errorf("TUNAdapters should be cleared after migration, got %v", cfg.SingBox.TUNAdapters)
	}
	if len(cfg.Supervisor.TUNAdapters) != 0 {
		t.Errorf("Supervisor.TUNAdapters should be cleared, got %v", cfg.Supervisor.TUNAdapters)
	}
	var sawDeprecated bool
	for _, w := range warnings {
		if strings.Contains(w, "deprecated") {
			sawDeprecated = true
		}
	}
	if !sawDeprecated {
		t.Errorf("expected deprecation warning, got %v", warnings)
	}
}

func TestMigrate_TUNAdaptersPluralFoldsToSingleInterface(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  tun_adapters: ["VPN Pilot (sing-box-tun)", "Подключение по локальной сети", "Ethernet"]
`
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.TUNInterface != "VPN Pilot (sing-box-tun)" {
		t.Errorf("TUNInterface = %q, want first plural entry", cfg.SingBox.TUNInterface)
	}
	if len(cfg.SingBox.TUNAdapters) != 0 {
		t.Errorf("plural list should be cleared, got %v", cfg.SingBox.TUNAdapters)
	}
	var sawIgnoring bool
	for _, w := range warnings {
		if strings.Contains(w, "ignoring the rest") {
			sawIgnoring = true
		}
	}
	if !sawIgnoring {
		t.Errorf("expected 'ignoring the rest' warning for plural→singular, got %v", warnings)
	}
}

func TestMigrate_TUNAdaptersSingleEntryNoIgnoringWarning(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  tun_adapters: ["only-one"]
`
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.TUNInterface != "only-one" {
		t.Errorf("TUNInterface = %q, want only-one", cfg.SingBox.TUNInterface)
	}
	for _, w := range warnings {
		if strings.Contains(w, "ignoring the rest") {
			t.Errorf("single-entry plural should not warn about ignoring, got %v", warnings)
		}
	}
}

func TestMigrate_TUNAdaptersAndTUNInterfaceConflict(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  tun_interface: "explicit-tun"
  tun_adapters: ["legacy-tun"]
`
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.TUNInterface != "explicit-tun" {
		t.Errorf("explicit TUNInterface should win, got %q", cfg.SingBox.TUNInterface)
	}
	var sawIgnore bool
	for _, w := range warnings {
		if strings.Contains(w, "ignoring singbox.tun_adapters") {
			sawIgnore = true
		}
	}
	if !sawIgnore {
		t.Errorf("expected conflict warning, got %v", warnings)
	}
}

func TestMigrate_ManualIgnoresTUNInterface(t *testing.T) {
	exe := execPath(t)
	json := writeJSON(t, `{"inbounds":[{"type":"tun","interface_name":"VPN Pilot (sing-box-tun)"}]}`)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: manual
  config: "` + json + `"
  tun_interface: "should-be-cleared"
  tun_route_address: ["0.0.0.0/1"]
`
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.TUNInterface != "" {
		t.Errorf("manual config mode should clear TUNInterface, got %q", cfg.SingBox.TUNInterface)
	}
	if cfg.SingBox.TUNRouteAddress != nil {
		t.Errorf("manual config mode should clear TUNRouteAddress, got %v", cfg.SingBox.TUNRouteAddress)
	}
	var sawIgnored, sawRouteIgnored bool
	for _, w := range warnings {
		if strings.Contains(w, "ignored in manual config mode") {
			sawIgnored = true
		}
		if strings.Contains(w, "tun_route_address is ignored") {
			sawRouteIgnored = true
		}
	}
	if !sawIgnored {
		t.Errorf("expected 'ignored in manual config mode' warning, got %v", warnings)
	}
	if !sawRouteIgnored {
		t.Errorf("expected tun_route_address manual warning, got %v", warnings)
	}
}

func TestMigrate_AutoFoldsConfigToEffectivePath(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  config: "/legacy/output.json"
`
	path := writeYAML(t, yaml)

	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if cfg.SingBox.Config != "" {
		t.Errorf("auto config mode should clear singbox.config, got %q", cfg.SingBox.Config)
	}
	if cfg.SingBox.EffectivePath != "/legacy/output.json" {
		t.Errorf("config should be folded to effective_path, got %q", cfg.SingBox.EffectivePath)
	}
	var sawWarn bool
	for _, w := range warnings {
		if strings.Contains(w, "effective_path") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Errorf("expected effective_path warning, got %v", warnings)
	}
}

func TestValidate_RoutingRequiresValidOutboundRef(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  ac-corp:
    run_by: user
    type: tunnel
    adapter: "Cisco AnyConnect"
profiles:
  corp: [ac-corp]
default_profile: corp
routing:
  default: "via:nope"
`
	path := writeYAML(t, yaml)
	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "nope") {
		t.Errorf("expected dangling-via error, got %v", err)
	}
}

func TestLoad_OnboardingEmptyConfigWithoutDefaultRoute(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
`
	path := writeYAML(t, yaml)
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !cfg.isOnboardingEmpty() {
		t.Fatalf("config should be onboarding-empty: clients=%d profiles=%d default_profile=%q",
			len(cfg.Clients), len(cfg.Profiles), cfg.DefaultProfile)
	}
	if cfg.Routing.Default != "" {
		t.Fatalf("Routing.Default = %q, want empty", cfg.Routing.Default)
	}
}

func TestLoad_OnboardingEmptyDanglingDefaultRouteNormalizesToDirect(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
routing:
  default: "via:karing"
`
	path := writeYAML(t, yaml)
	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Routing.Default != "direct" {
		t.Fatalf("Routing.Default = %q, want direct", cfg.Routing.Default)
	}
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "routing.default") && strings.Contains(w, "safe direct") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected first-start routing.default warning, got %v", warnings)
	}
}

func TestValidate_RoutingAcceptsKnownRefs(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  ac-corp:
    run_by: user
    type: tunnel
    adapter: "Cisco AnyConnect"
profiles:
  corp: [ac-corp]
default_profile: corp
routing:
  default: "via:ac-corp"
  rules:
    - match: { domain_suffix: [".corp.example.com"] }
      outbound: "via:ac-corp"
    - match: { ip_cidr: ["192.168.0.0/16"] }
      outbound: "direct"
dns:
  servers:
    - { tag: public, address: "1.1.1.1" }
    - { tag: corp, address: "10.1.1.1", via: ac-corp }
  rules:
    - { domain_suffix: [".corp.example.com"], server: corp }
`
	path := writeYAML(t, yaml)
	cfg, _, err := Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Routing.Default != "via:ac-corp" {
		t.Errorf("Routing.Default = %q", cfg.Routing.Default)
	}
	if len(cfg.Routing.Rules) != 2 {
		t.Errorf("Routing.Rules len = %d, want 2", len(cfg.Routing.Rules))
	}
	if len(cfg.DNS.Rules) != 1 || cfg.DNS.Rules[0].Server != "corp" {
		t.Errorf("DNS.Rules unexpected: %+v", cfg.DNS.Rules)
	}
	if cfg.DNS.Servers[1].Detour != "via:ac-corp" {
		t.Errorf("DNS.Servers[1].Detour = %q, want via:ac-corp", cfg.DNS.Servers[1].Detour)
	}
}

func TestLoad_DNSServerDetourKeyRejected(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  ac-corp:
    run_by: user
    type: tunnel
    adapter: "Cisco AnyConnect"
profiles:
  corp: [ac-corp]
default_profile: corp
dns:
  servers:
    - { tag: corp, address: "10.1.1.1", detour: "via:ac-corp" }
`
	path := writeYAML(t, yaml)
	_, _, err := Load(path)
	if err == nil {
		t.Fatal("expected dns.servers[].detour to be rejected")
	}
	if !strings.Contains(err.Error(), "dns.servers[0].detour is no longer supported") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestLoad_DNSServerViaMissingSpaceAcceptedWithWarning(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  home: [karing]
default_profile: home
dns:
  servers:
    - { tag: public, address: "https://1.1.1.1/dns-query", via:karing }
`
	path := writeYAML(t, yaml)
	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DNS.Servers[0].Detour != "via:karing" {
		t.Fatalf("DNS.Servers[0].Detour = %q, want via:karing", cfg.DNS.Servers[0].Detour)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), `dns.servers[0].via:karing parsed as "via: karing"`) {
		t.Fatalf("missing malformed via warning: %#v", warnings)
	}
}

func TestLoad_DNSServerCanonicalViaNoWarning(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  home: [karing]
default_profile: home
dns:
  servers:
    - { tag: public, address: "https://1.1.1.1/dns-query", via: karing }
`
	path := writeYAML(t, yaml)
	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.DNS.Servers[0].Detour != "via:karing" {
		t.Fatalf("DNS.Servers[0].Detour = %q, want via:karing", cfg.DNS.Servers[0].Detour)
	}
	for _, warning := range warnings {
		if strings.Contains(warning, "parsed as") {
			t.Fatalf("canonical via should not emit parse warning: %#v", warnings)
		}
	}
}

func TestLoad_DNSServerViaDuplicateMalformedRejected(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
  other:
    run_by: user
    type: proxy
    port: 3068
profiles:
  home: [karing, other]
default_profile: home
dns:
  servers:
    - { tag: public, address: "https://1.1.1.1/dns-query", via: other, via:karing }
`
	path := writeYAML(t, yaml)
	_, _, err := Load(path)
	if err == nil {
		t.Fatal("expected duplicate via fields to be rejected")
	}
	if !strings.Contains(err.Error(), `has both "via" and malformed "via:karing"`) {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestValidate_DNSRuleDanglingServerRejected(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  ac-corp:
    run_by: user
    type: tunnel
    adapter: "Cisco AnyConnect"
profiles:
  corp: [ac-corp]
default_profile: corp
dns:
  servers:
    - { tag: public, address: "1.1.1.1" }
  rules:
    - { domain_suffix: [".x"], server: "missing-tag" }
`
	path := writeYAML(t, yaml)
	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "missing-tag") {
		t.Errorf("expected dangling-server error, got %v", err)
	}
}

func TestLoad_AccessGroupsValidateViaReferences(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  default: [karing]
default_profile: default
access_groups:
  public:
    via: missing
    default: true
`
	path := writeYAML(t, yaml)
	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), `access_groups.public.via = "via:missing" references unknown client "missing"`) {
		t.Fatalf("expected access group via validation error, got %v", err)
	}
}

func TestLoad_AccessGroupsParseUnifiedPolicyBlock(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  openvpn:
    run_by: user
    type: tunnel
    adapter: "OpenVPN TAP-Windows6"
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  default: [karing, openvpn]
default_profile: default
access_groups:
  corporate:
    via: openvpn
    domains: [corp-y.example]
    ip_cidrs: ["10.0.0.0/8"]
    dns:
      servers: ["10.1.1.1"]
  public:
    via: karing
    default: true
    dns:
      servers: ["1.1.1.1"]
`
	path := writeYAML(t, yaml)
	cfg, warnings, err := Load(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %v", warnings)
	}
	if !cfg.AccessGroups["public"].Default {
		t.Fatalf("public access group should be default")
	}
	if cfg.AccessGroups["corporate"].Via != "openvpn" {
		t.Fatalf("corporate via = %q", cfg.AccessGroups["corporate"].Via)
	}
}

// TestLoad_LoggingFileRelativeBecomesAbsolute — B70. The user-supplied log
// path "./watchdog.log" (default and a common authored value) is resolved
// against the cwd at Load time so the live path stays stable regardless of
// where the watchdog was launched from.
func TestLoad_LoggingFileRelativeBecomesAbsolute(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
logging:
  file: "./watchdog.log"
`
	cfg, _, err := Load(writeYAML(t, yaml))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if !filepath.IsAbs(cfg.Logging.File) {
		t.Fatalf("logging.file = %q is not absolute after Load", cfg.Logging.File)
	}
	if !strings.HasSuffix(strings.ToLower(filepath.Clean(cfg.Logging.File)), strings.ToLower(filepath.Clean("watchdog.log"))) {
		t.Fatalf("logging.file = %q does not end with watchdog.log", cfg.Logging.File)
	}
	// B70 follow-up: RawFile must preserve the ORIGINAL relative path so the
	// downstream doctor check can WARN. If absolutize runs before RawFile is
	// captured, RawFile gets the post-absolute path and the WARN becomes
	// dead code in production.
	if cfg.Logging.RawFile != "./watchdog.log" {
		t.Fatalf("RawFile = %q, want %q (original relative path before absolutize)", cfg.Logging.RawFile, "./watchdog.log")
	}
}

// TestLoad_LoggingFileDefaultBecomesAbsolute — B70. When the user omits
// logging.file entirely, applyDefaults fills in "./watchdog.log" first, then
// the B70 absolutize step turns it into an absolute path.
func TestLoad_LoggingFileDefaultBecomesAbsolute(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
`
	cfg, _, err := Load(writeYAML(t, yaml))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if !filepath.IsAbs(cfg.Logging.File) {
		t.Fatalf("default logging.file = %q is not absolute after Load", cfg.Logging.File)
	}
}

// TestLoad_AutoAcceptsValidTUNRouteExcludeAddress — B71. The three CIDR
// shapes called out in the task (IPv4 /24, IPv4 /0-ish, IPv6 ::/0) all pass.
func TestLoad_AutoAcceptsValidTUNRouteExcludeAddress(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  tun_route_exclude_address:
    - "10.0.0.0/24"
    - "::/0"
    - "192.168.7.0/24"
`
	cfg, _, err := Load(writeYAML(t, yaml))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	if len(cfg.SingBox.TUNRouteExcludeAddress) != 3 {
		t.Fatalf("TUNRouteExcludeAddress = %v, want 3 entries", cfg.SingBox.TUNRouteExcludeAddress)
	}
}

// TestLoad_AutoRejectsInvalidTUNRouteExcludeAddress — B71. Each rejected
// shape from the task spec gets its own subtest so a failure pinpoints which
// shape regressed.
func TestLoad_AutoRejectsInvalidTUNRouteExcludeAddress(t *testing.T) {
	exe := execPath(t)
	cases := []struct {
		name string
		cidr string
	}{
		{"prefix-out-of-range", "10.0.0.0/33"},
		{"garbage", "not-a-cidr"},
		{"no-prefix", "192.168.7.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  tun_route_exclude_address: ["` + tc.cidr + `"]
`
			_, _, err := Load(writeYAML(t, yaml))
			if err == nil {
				t.Fatalf("Load accepted invalid CIDR %q", tc.cidr)
			}
			if !strings.Contains(err.Error(), "singbox.tun_route_exclude_address[0]") ||
				!strings.Contains(err.Error(), "not a valid CIDR") {
				t.Fatalf("error = %v, want field+\"not a valid CIDR\"", err)
			}
		})
	}
}

// admin_bypass_hosts accepts bare IPs (the common case — a server IP from
// ~/.ssh/config) and CIDRs; AdminBypassCIDRs() normalizes to host-CIDR.
func TestLoad_AdminBypassHostsAcceptsIPAndCIDR(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  admin_bypass_hosts:
    - "198.51.100.191"
    - "198.51.100.94/32"
    - "2001:db8::1"
`
	cfg, _, err := Load(writeYAML(t, yaml))
	if err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
	got := cfg.SingBox.AdminBypassCIDRs()
	want := []string{"198.51.100.191/32", "198.51.100.94/32", "2001:db8::1/128"}
	if len(got) != len(want) {
		t.Fatalf("AdminBypassCIDRs = %v, want %v", got, want)
	}
	for i, w := range want {
		if got[i] != w {
			t.Errorf("AdminBypassCIDRs[%d] = %q, want %q", i, got[i], w)
		}
	}
}

func TestLoad_AdminBypassHostsRejectsGarbage(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  admin_bypass_hosts: ["not-an-ip"]
`
	_, _, err := Load(writeYAML(t, yaml))
	if err == nil {
		t.Fatal("Load accepted garbage admin_bypass_hosts entry")
	}
	if !strings.Contains(err.Error(), "singbox.admin_bypass_hosts[0]") ||
		!strings.Contains(err.Error(), "not a valid IP or CIDR") {
		t.Fatalf("error = %v, want field+\"not a valid IP or CIDR\"", err)
	}
}

// TestLoad_AccessGroupsAcceptValidIPCidrs — B71. CIDR validation for
// access_groups.<name>.ip_cidrs accepts the same shapes as
// tun_route_exclude_address.
func TestLoad_AccessGroupsAcceptValidIPCidrs(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  default: [karing]
default_profile: default
access_groups:
  corp:
    via: karing
    ip_cidrs:
      - "10.0.0.0/24"
      - "::/0"
      - "192.168.7.0/24"
`
	if _, _, err := Load(writeYAML(t, yaml)); err != nil {
		t.Fatalf("Load returned error: %v", err)
	}
}

// TestLoad_AccessGroupsRejectInvalidIPCidrs — B71. Same rejection cases as
// the tun_route_exclude_address spec.
func TestLoad_AccessGroupsRejectInvalidIPCidrs(t *testing.T) {
	exe := execPath(t)
	cases := []struct {
		name string
		cidr string
	}{
		{"prefix-out-of-range", "10.0.0.0/33"},
		{"garbage", "not-a-cidr"},
		{"no-prefix", "192.168.7.0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  default: [karing]
default_profile: default
access_groups:
  corp:
    via: karing
    ip_cidrs: ["` + tc.cidr + `"]
`
			_, _, err := Load(writeYAML(t, yaml))
			if err == nil {
				t.Fatalf("Load accepted invalid CIDR %q", tc.cidr)
			}
			if !strings.Contains(err.Error(), "access_groups.corp.ip_cidrs[0]") ||
				!strings.Contains(err.Error(), "not a valid CIDR") {
				t.Fatalf("error = %v, want access_groups.corp.ip_cidrs[0]+\"not a valid CIDR\"", err)
			}
		})
	}
}

func TestLoad_RouteRuleTagOutboundRef(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  overrides:
    extra_outbounds:
      - { type: socks, tag: ru-exit, server: "203.0.113.7", server_port: 1080 }
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  default: [karing]
default_profile: default
routing:
  rules:
    - match: { ip_cidr: ["203.0.113.9/32"] }
      outbound: tag:ru-exit
dns:
  servers:
    - tag: pub
      address: "1.1.1.1"
      via: tag:ru-exit
`
	cfg, _, err := Load(writeYAML(t, yaml))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Routing.Rules[0].Outbound; got != "tag:ru-exit" {
		t.Errorf("routing.rules[0].outbound = %q, want tag:ru-exit", got)
	}
	if got := cfg.DNS.Servers[0].Detour; got != "tag:ru-exit" {
		t.Errorf("dns.servers[0].via = %q, want tag:ru-exit (normalize must not via:-prefix tag refs)", got)
	}
}

func TestLoad_RouteRuleTagOutboundRefUnknownTag(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  default: [karing]
default_profile: default
routing:
  rules:
    - match: { ip_cidr: ["203.0.113.9/32"] }
      outbound: tag:missing
`
	_, _, err := Load(writeYAML(t, yaml))
	if err == nil || !strings.Contains(err.Error(), `references unknown singbox.overrides.extra_outbounds tag "missing"`) {
		t.Fatalf("error = %v, want unknown extra_outbounds tag", err)
	}
}

func TestLoad_RoutingDefaultRejectsTagRef(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  overrides:
    extra_outbounds:
      - { type: socks, tag: ru-exit, server: "203.0.113.7", server_port: 1080 }
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  default: [karing]
default_profile: default
routing:
  default: tag:ru-exit
`
	_, _, err := Load(writeYAML(t, yaml))
	if err == nil || !strings.Contains(err.Error(), "routing.default") || !strings.Contains(err.Error(), "tag:<extra-outbound>") {
		t.Fatalf("error = %v, want routing.default tag: rejection", err)
	}
}

// B138: a padded tag used to pass validation through a trim-tolerant match
// while the generator appended the outbound verbatim — the emitted rule then
// referenced a tag nothing declared and sing-box failed at start.
func TestLoad_ExtraOutboundTagRejectsWhitespacePadding(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  overrides:
    extra_outbounds:
      - { type: socks, tag: "ru-exit ", server: "203.0.113.7", server_port: 1080 }
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  default: [karing]
default_profile: default
routing:
  rules:
    - match: { ip_cidr: ["203.0.113.9/32"] }
      outbound: tag:ru-exit
`
	_, _, err := Load(writeYAML(t, yaml))
	if err == nil {
		t.Fatal("Load accepted extra_outbounds tag with trailing whitespace")
	}
	if !strings.Contains(err.Error(), "singbox.overrides.extra_outbounds[0].tag") || !strings.Contains(err.Error(), `"ru-exit "`) {
		t.Fatalf("error = %v, want extra_outbounds[0].tag with the quoted padded tag", err)
	}
}

func TestLoad_ExtraInboundTagRejectsWhitespacePadding(t *testing.T) {
	exe := execPath(t)
	yaml := `singbox:
  path: "` + exe + `"
  config_mode: auto
  overrides:
    extra_inbounds:
      - { type: socks, tag: " extra-socks", listen: "127.0.0.1", listen_port: 1081 }
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  default: [karing]
default_profile: default
`
	_, _, err := Load(writeYAML(t, yaml))
	if err == nil {
		t.Fatal("Load accepted extra_inbounds tag with leading whitespace")
	}
	if !strings.Contains(err.Error(), "singbox.overrides.extra_inbounds[0].tag") || !strings.Contains(err.Error(), `" extra-socks"`) {
		t.Fatalf("error = %v, want extra_inbounds[0].tag with the quoted padded tag", err)
	}
}
