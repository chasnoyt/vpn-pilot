package wizard

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
)

// TestConvertManualToAuto_BackupFilenameHasNoColon guards against B68: the
// backup file is created next to the source JSON, and on Windows any colon in
// the filename makes os.WriteFile fail with "invalid argument". The historical
// time.RFC3339 timestamp (e.g. 2026-06-06T18:33:44+03:00) contains colons —
// the fix switched to the dash-only format already used by writer.Save.
func TestConvertManualToAuto_BackupFilenameHasNoColon(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "singbox.json")

	// Minimal valid sing-box JSON that ImportSuggest can parse. No outbounds
	// or routes — the importer is tolerant of missing sections and just emits
	// warnings; that's enough to reach the backup-write codepath.
	src := []byte(`{"inbounds":[{"type":"tun","interface_name":"singbox-master-tun"}]}`)
	if err := os.WriteFile(jsonPath, src, 0o644); err != nil {
		t.Fatalf("seed JSON: %v", err)
	}

	cfg := &config.Config{}
	cfg.SingBox.Config = jsonPath

	msg, _, err := convertManualToAuto(cfg, System{})
	if err != nil {
		t.Fatalf("convertManualToAuto: %v", err)
	}
	if msg == "" {
		t.Fatalf("convertManualToAuto returned empty status message")
	}

	// Locate the backup the function created. Its name starts with
	// "singbox.json.manual.bak.".
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var backups []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if strings.HasPrefix(e.Name(), "singbox.json.manual.bak.") {
			backups = append(backups, e.Name())
		}
	}
	sort.Strings(backups)
	if len(backups) != 1 {
		t.Fatalf("expected exactly one backup file, got %v", backups)
	}
	backup := backups[0]

	// The core regression: no colon anywhere in the filename. On Windows the
	// presence of ':' makes os.WriteFile fail before this assertion would
	// even run, but checking explicitly documents the invariant and keeps
	// the test meaningful on Linux/macOS too.
	if strings.Contains(backup, ":") {
		t.Errorf("backup filename %q contains ':' (Windows-illegal)", backup)
	}

	// Sanity: backup content matches the source bytes byte-for-byte.
	got, err := os.ReadFile(filepath.Join(dir, backup))
	if err != nil {
		t.Fatalf("read backup: %v", err)
	}
	if string(got) != string(src) {
		t.Errorf("backup content mismatch:\n got: %s\nwant: %s", got, src)
	}

	// And the config flipped to auto mode as documented.
	if cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		t.Errorf("ConfigMode = %q, want %q", cfg.SingBox.ConfigMode, config.SingBoxConfigModeAuto)
	}

	// B68 follow-up: pin the exact timestamp shape so a future regression
	// can't slide in a Windows-illegal character (':' '*' '?' '<' '>' '|' '"')
	// AND so the millisecond suffix that prevents same-second collisions
	// stays in place. Format: YYYY-MM-DD-HH-MM-SS-mmm (3-digit millis).
	stampRe := regexp.MustCompile(`^singbox\.json\.manual\.bak\.\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2}-\d{3}$`)
	if !stampRe.MatchString(backup) {
		t.Errorf("backup filename %q does not match expected dash-only millisecond shape", backup)
	}
}

// TestConvertManualToAuto_SameSecondBackupsDoNotCollide — B68 follow-up.
// Two conversions invoked back-to-back (well within the same wall-clock
// second) must produce DIFFERENT backup files, even when both fall into the
// same millisecond.
func TestConvertManualToAuto_SameSecondBackupsDoNotCollide(t *testing.T) {
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "singbox.json")

	src := []byte(`{"inbounds":[{"type":"tun","interface_name":"singbox-master-tun"}]}`)
	if err := os.WriteFile(jsonPath, src, 0o644); err != nil {
		t.Fatalf("seed JSON: %v", err)
	}

	// First conversion.
	cfg1 := &config.Config{}
	cfg1.SingBox.Config = jsonPath
	if _, _, err := convertManualToAuto(cfg1, System{}); err != nil {
		t.Fatalf("first conversion: %v", err)
	}

	// Re-seed the source — first conversion blanked cfg.SingBox.Config but
	// left the file on disk. Same content is fine; we only care that the
	// second backup path differs.
	if err := os.WriteFile(jsonPath, src, 0o644); err != nil {
		t.Fatalf("re-seed JSON: %v", err)
	}
	cfg2 := &config.Config{}
	cfg2.SingBox.Config = jsonPath
	if _, _, err := convertManualToAuto(cfg2, System{}); err != nil {
		t.Fatalf("second conversion: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	var backups []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "singbox.json.manual.bak.") {
			backups = append(backups, e.Name())
		}
	}
	if len(backups) != 2 {
		t.Fatalf("expected 2 backups (one per conversion), got %d: %v", len(backups), backups)
	}
	if backups[0] == backups[1] {
		t.Fatalf("backup filenames collided: %v — millisecond suffix missing or stripped", backups)
	}
}

// A taken name must get a suffix, and the earlier backup keeps its content.
func TestWriteNewBackup_NeverOverwrites(t *testing.T) {
	base := filepath.Join(t.TempDir(), "singbox.json.manual.bak.stamp")
	want := map[string]string{base: "first", base + "-2": "second", base + "-3": "third"}
	for _, content := range []string{"first", "second", "third"} {
		got, err := writeNewBackup(base, []byte(content))
		if err != nil {
			t.Fatalf("writeNewBackup(%q): %v", content, err)
		}
		if want[got] != content {
			t.Errorf("content %q was written to %q", content, got)
		}
	}
	for path, content := range want {
		b, err := os.ReadFile(path)
		if err != nil || string(b) != content {
			t.Errorf("%s = %q, %v; want %q", path, b, err, content)
		}
	}
}
