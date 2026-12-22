package logger

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
)

func TestCleanupRotatedLogsDeletesTimestampedBackupsOnly(t *testing.T) {
	dir := t.TempDir()
	current := filepath.Join(dir, "watchdog.log")
	files := map[string]bool{
		"watchdog-2026-04-27T10-20-30.000.log":    true,
		"watchdog-2026-04-27T10-20-31.000.log.gz": true,
		"watchdog.log":                      false,
		"watchdog-old.log":                  false,
		"watchdog-2026-04-27.log":           false,
		"other-2026-04-27T10-20-30.000.log": false,
	}
	for name := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cleanupRotatedLogs(current)

	for name, wantDeleted := range files {
		_, err := os.Stat(filepath.Join(dir, name))
		deleted := os.IsNotExist(err)
		if deleted != wantDeleted {
			t.Fatalf("%s deleted=%v, want %v", name, deleted, wantDeleted)
		}
	}
}

func TestNewWithZeroBackupsDeletesRotatedLogs(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "watchdog.log")
	log, closer := New(config.Logging{
		File:       logPath,
		MaxSizeMB:  1,
		MaxBackups: 0,
	}, false)
	defer closer.Close()

	payload := strings.Repeat("x", 128*1024)
	for i := 0; i < 12; i++ {
		log.Info().Str("payload", payload).Msg("fill")
	}
	if err := closer.Close(); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.Name() != "watchdog.log" {
			t.Fatalf("unexpected rotated log retained: %s", entry.Name())
		}
	}
}

// B140: the tripwire in cmd/watchdog can only recognise a test-written line if
// the logger labels it, so the stamp is contract, not decoration.
func TestNewStampsTheTestSessionWhenTheEnvIsSet(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog.log")
	t.Setenv(TestSessionEnv, "run-b140")

	log, closer := New(config.Logging{File: path, MaxSizeMB: 1, MaxBackups: 1}, false)
	log.Info().Msg("hello")
	closer.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"test_session":"run-b140"`) {
		t.Fatalf("log line = %s, want a test_session field", data)
	}
}

func TestNewLeavesProductionLinesUnstamped(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watchdog.log")
	t.Setenv(TestSessionEnv, "")

	log, closer := New(config.Logging{File: path, MaxSizeMB: 1, MaxBackups: 1}, false)
	log.Info().Msg("hello")
	closer.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "test_session") {
		t.Fatalf("log line = %s, want no test_session field when the env is unset", data)
	}
}
