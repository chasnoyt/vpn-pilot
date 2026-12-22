package wizard

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
)

// minimalCfg builds a config minimally complete to render and reload via
// wizard.Save. Local to this file so the test fixture stays close to the
// behavior under test.
func minimalCfg() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			Path:          "C:/singbox/sing-box.exe",
			ConfigMode:    config.SingBoxConfigModeAuto,
			EffectivePath: "./sing-box/sing-box.effective.json",
			TUNInterface:  "VPN Pilot (sing-box-tun)",
			Cleanup:       config.CleanupAuto,
		},
		Clients: map[string]config.ClientSpec{
			"ac-corp": {
				RunBy:     config.RunByUser,
				Type:      config.TypeTunnel,
				Kind:      config.KindCisco,
				Adapter:   "Cisco AnyConnect",
				WaitForUp: 60 * time.Second,
			},
		},
		Profiles:       map[string][]string{"corp": {"ac-corp"}},
		DefaultProfile: "corp",
		Supervisor: config.Supervisor{
			ShutdownTimeout: 15 * time.Second,
			MaxRestarts:     10,
			RestartWindow:   5 * time.Minute,
		},
	}
}

func listBackups(t *testing.T, dir, base string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir(%q): %v", dir, err)
	}
	prefix := base + ".bak."
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasPrefix(e.Name(), prefix) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names
}

func TestSave_FreshNoBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	bak, err := Save(minimalCfg(), path)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if bak != "" {
		t.Errorf("backup path on fresh save = %q, want empty", bak)
	}
	if got := listBackups(t, dir, "config.yaml"); len(got) != 0 {
		t.Errorf("fresh save should not produce a backup, got %v", got)
	}
}

func TestSave_OverwriteCreatesBackup(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("# old config\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}

	bak, err := Save(minimalCfg(), path)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if bak == "" {
		t.Fatal("expected backup path on overwrite, got empty")
	}
	got := listBackups(t, dir, "config.yaml")
	if len(got) != 1 {
		t.Fatalf("want exactly 1 backup, got %d: %v", len(got), got)
	}
	if filepath.Join(dir, got[0]) != bak {
		t.Errorf("listed backup %q != returned path %q", got[0], bak)
	}
}

func TestSave_PrunesOlderBackupsKeepsOnlyLatest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	if err := os.WriteFile(path, []byte("# current\n"), 0o644); err != nil {
		t.Fatalf("seed config: %v", err)
	}
	stale := []string{
		"config.yaml.bak.2025-01-01-00-00-00",
		"config.yaml.bak.2025-06-15-12-30-45",
		"config.yaml.bak.2026-04-26-20-58-49",
	}
	for _, name := range stale {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("old"), 0o644); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}

	bak, err := Save(minimalCfg(), path)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if bak == "" {
		t.Fatal("expected backup path on overwrite")
	}

	got := listBackups(t, dir, "config.yaml")
	if len(got) != 1 {
		t.Fatalf("want exactly 1 backup after prune, got %d: %v", len(got), got)
	}
	if filepath.Join(dir, got[0]) != bak {
		t.Errorf("surviving backup %q != just-created %q", got[0], bak)
	}
	for _, name := range stale {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("stale backup %s should have been pruned", name)
		}
	}
}

func TestSave_PruneIgnoresUnrelatedFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("# current\n"), 0o644); err != nil {
		t.Fatalf("seed: %v", err)
	}
	keepers := map[string][]byte{
		"other.yaml":          []byte("not config"),
		"config.yaml.tmp.123": []byte("not a backup"),
		"backup-of-something": []byte("misc"),
	}
	for name, content := range keepers {
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatalf("seed %s: %v", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "config.yaml.bak.2025-01-01-00-00-00"), []byte("old"), 0o644); err != nil {
		t.Fatalf("seed stale backup: %v", err)
	}

	if _, err := Save(minimalCfg(), path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	for name := range keepers {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("unrelated file %s was deleted: %v", name, err)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "config.yaml.bak.2025-01-01-00-00-00")); err == nil {
		t.Errorf("matching stale backup should have been pruned")
	}
}

func TestPruneOldBackups_NoOpWhenDirUnreadable(t *testing.T) {
	// Best-effort: must not panic when the parent dir does not exist.
	missing := filepath.Join(t.TempDir(), "no-such-dir")
	pruneOldBackups(filepath.Join(missing, "config.yaml"),
		filepath.Join(missing, "config.yaml.bak.foo"))
}

// The TUI saves config.yaml on its own (client auto-add, wizard exit). A knob
// the writer does not know about disappears on the next save — silently, and
// here that would mean fail-closed routing turning itself off. Round-trip it.
func TestSave_PreservesOnClientDownBlock(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	cfg := minimalCfg()
	cfg.Routing = config.Routing{Default: "via:ac-corp", OnClientDown: config.OnClientDownBlock}
	if _, err := Save(cfg, path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if !strings.Contains(string(data), "on_client_down: block") {
		t.Fatalf("saved config lost routing.on_client_down:\n%s", data)
	}
}

// The default verdict is what applyDefaults fills in, not something the user
// asked for: writing it back would put a line in every config for nothing.
func TestSave_OmitsDefaultOnClientDown(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	cfg := minimalCfg()
	cfg.Routing = config.Routing{Default: "via:ac-corp", OnClientDown: config.OnClientDownPass}
	if _, err := Save(cfg, path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	if strings.Contains(string(data), "on_client_down") {
		t.Fatalf("default on_client_down must not be written back:\n%s", data)
	}
}

// B135: the canary is the only probe that dials plain TCP past the proxy, and
// the writer used to drop the whole block — a save turned observation off
// without telling anyone.
func TestSave_PreservesDirectEgressCanary(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	cfg := minimalCfg()
	cfg.Egress = config.Egress{
		Enabled: true,
		Direct: config.EgressDirect{
			Enabled:  true,
			Host:     "www.gstatic.com:443",
			Timeout:  2 * time.Second,
			Interval: 5 * time.Minute,
		},
	}
	if _, err := Save(cfg, path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	back, _, err := config.Load(path)
	if err != nil {
		t.Fatalf("reload saved config: %v", err)
	}
	got := back.Egress.Direct
	if !got.Enabled || got.Host != "www.gstatic.com:443" || got.Timeout != 2*time.Second || got.Interval != 5*time.Minute {
		data, _ := os.ReadFile(path)
		t.Fatalf("egress.direct after round-trip = %+v, want the saved block:\n%s", got, data)
	}
}

// Same class: expect_by_profile was silently dropped on save, which quietly
// disarmed the geo-mismatch alert.
func TestSave_PreservesEgressExpectByProfile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	cfg := minimalCfg()
	cfg.Egress = config.Egress{
		Enabled: true,
		ExpectByProfile: map[string]config.EgressExpect{
			"corp": {Country: "RU", ASN: "AS12345"},
		},
	}
	if _, err := Save(cfg, path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	back, _, err := config.Load(path)
	if err != nil {
		t.Fatalf("reload saved config: %v", err)
	}
	got, ok := back.Egress.ExpectByProfile["corp"]
	if !ok || got.Country != "RU" || got.ASN != "AS12345" {
		data, _ := os.ReadFile(path)
		t.Fatalf("expect_by_profile after round-trip = %+v (ok=%v), want the saved entry:\n%s", got, ok, data)
	}
}

// B176: a custom cap and the opt-out (negative) survive a save; the default
// is not written, so untouched configs keep their shape.
func TestSave_PreservesFrozenRetryMax(t *testing.T) {
	for _, v := range []time.Duration{30 * time.Minute, -time.Second} {
		path := filepath.Join(t.TempDir(), "config.yaml")
		cfg := minimalCfg()
		cfg.Supervisor.FrozenRetryMax = v
		if _, err := Save(cfg, path); err != nil {
			t.Fatalf("Save(%s): %v", v, err)
		}
		back, _, err := config.Load(path)
		if err != nil {
			t.Fatalf("reload saved config (%s): %v", v, err)
		}
		if back.Supervisor.FrozenRetryMax != v {
			data, _ := os.ReadFile(path)
			t.Fatalf("frozen_retry_max after round-trip = %s, want %s:\n%s", back.Supervisor.FrozenRetryMax, v, data)
		}
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	cfg := minimalCfg()
	cfg.Supervisor.FrozenRetryMax = config.DefaultFrozenRetryMax
	if _, err := Save(cfg, path); err != nil {
		t.Fatalf("Save(default): %v", err)
	}
	if data, _ := os.ReadFile(path); strings.Contains(string(data), "frozen_retry_max") {
		t.Fatalf("default frozen_retry_max written to config:\n%s", data)
	}
}

// B120.b / B135 class: the bridge's peer scope and its standby front must
// survive a save. Dropping allow_from would turn a scoped listener into a
// config that no longer loads; dropping standby would silently retire the
// durable proxy address a consumer points HTTP(S)_PROXY at.
func TestSave_PreservesBridgeScopeAndStandby(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")

	cfg := minimalCfg()
	cfg.EgressBridge = config.EgressBridge{
		Enabled:     true,
		Listen:      "0.0.0.0:18080",
		Upstream:    "127.0.0.1:18083",
		HoldTimeout: 3 * time.Second,
		AllowFrom:   []string{"172.24.160.0/20"},
		Standby: config.Standby{
			Listen:        "127.0.0.1:18082",
			OwnerBeacon:   "127.0.0.1:18081",
			ProbeInterval: time.Second,
			HandbackAfter: 3,
		},
	}
	if _, err := Save(cfg, path); err != nil {
		t.Fatalf("Save: %v", err)
	}

	back, _, err := config.Load(path)
	if err != nil {
		data, _ := os.ReadFile(path)
		t.Fatalf("reload saved config: %v\n%s", err, data)
	}
	if len(back.EgressBridge.AllowFrom) != 1 || back.EgressBridge.AllowFrom[0] != "172.24.160.0/20" {
		t.Errorf("allow_from after round-trip = %v, want the saved scope", back.EgressBridge.AllowFrom)
	}
	sb := back.EgressBridge.Standby
	if sb.Listen != "127.0.0.1:18082" || sb.OwnerBeacon != "127.0.0.1:18081" || sb.ProbeInterval != time.Second || sb.HandbackAfter != 3 {
		data, _ := os.ReadFile(path)
		t.Errorf("standby after round-trip = %+v, want the saved block:\n%s", sb, data)
	}
}
