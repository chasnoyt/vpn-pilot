package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClassifySelfPerf(t *testing.T) {
	now := time.Now()
	fresh := func() *selfPerfState { return &selfPerfState{} }

	if v := classifySelfPerf(8, now, fresh(), true); v != selfPerfDebug {
		t.Fatalf("steady state: %v, want debug", v)
	}
	if v := classifySelfPerf(35, now, fresh(), true); v != selfPerfWarn {
		t.Fatalf("elevated: %v, want warn", v)
	}
	if v := classifySelfPerf(90, now, fresh(), true); v != selfPerfCapture {
		t.Fatalf("storm: %v, want capture", v)
	}
	// No profile directory: a storm still reaches the log at WARN.
	if v := classifySelfPerf(90, now, fresh(), false); v != selfPerfWarn {
		t.Fatalf("storm without dir: %v, want warn", v)
	}
	// One capture per storm.
	st := fresh()
	st.lastCapture, st.lastWarn = now.Add(-time.Minute), now.Add(-time.Minute)
	if v := classifySelfPerf(90, now, st, true); v != selfPerfDebug {
		t.Fatalf("storm inside both cooldowns: %v, want debug", v)
	}
	st.lastCapture = now.Add(-selfPerfProfileCooldown)
	if v := classifySelfPerf(90, now, st, true); v != selfPerfCapture {
		t.Fatalf("storm after capture cooldown: %v, want capture", v)
	}
	// A capture already running is never doubled.
	st = fresh()
	st.capturing.Store(true)
	if v := classifySelfPerf(90, now, st, true); v != selfPerfWarn {
		t.Fatalf("storm while capturing: %v, want warn", v)
	}
}

func TestCaptureSelfProfile_WritesSetAndPrunes(t *testing.T) {
	dir := t.TempDir()
	// Seed older sets: after the capture only the newest selfPerfKeepProfiles remain.
	for i := 0; i < selfPerfKeepProfiles+2; i++ {
		stamp := "20200101-00000" + string(rune('0'+i))
		for _, name := range []string{"watchdog-cpu-" + stamp + ".pprof", "watchdog-goroutines-" + stamp + ".txt"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	path, err := captureSelfProfile(context.Background(), dir, "20990101-000000", 50*time.Millisecond)
	if err != nil {
		t.Fatalf("capture: %v", err)
	}
	if fi, err := os.Stat(path); err != nil || fi.Size() == 0 {
		t.Fatalf("cpu profile missing or empty: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "watchdog-goroutines-20990101-000000.txt")); err != nil {
		t.Fatalf("goroutine dump missing: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "watchdog-allocs-20990101-000000.pprof")); err != nil || fi.Size() == 0 {
		t.Fatalf("allocation profile missing or empty: %v", err)
	}
	for _, pattern := range []string{"watchdog-cpu-*.pprof", "watchdog-goroutines-*.txt"} {
		files, _ := filepath.Glob(filepath.Join(dir, pattern))
		if len(files) != selfPerfKeepProfiles {
			t.Fatalf("%s: %d files kept, want %d", pattern, len(files), selfPerfKeepProfiles)
		}
	}
}

// The manual trigger is consumed by the sample that takes it: one request,
// one capture, and no request when the file (or the directory) is absent.
func TestTakeSelfProfileRequest_ConsumesTheFile(t *testing.T) {
	dir := t.TempDir()
	if takeSelfProfileRequest(dir) {
		t.Fatal("request reported with no request file")
	}
	if takeSelfProfileRequest(filepath.Join(dir, "missing")) {
		t.Fatal("request reported for a directory that does not exist")
	}
	req := filepath.Join(dir, selfPerfRequestFile)
	if err := os.WriteFile(req, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if !takeSelfProfileRequest(dir) {
		t.Fatal("request file present but not taken")
	}
	if _, err := os.Stat(req); !os.IsNotExist(err) {
		t.Fatalf("request file survived being taken: %v", err)
	}
	if takeSelfProfileRequest(dir) {
		t.Fatal("one request produced a second capture")
	}
}

func TestCaptureSelfProfile_StopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if _, err := captureSelfProfile(ctx, t.TempDir(), "20990101-000001", time.Hour); err != nil {
		t.Fatalf("capture: %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("cancelled capture still waited for the full duration")
	}
}
