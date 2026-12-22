package process

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
)

type leakPIDs struct {
	Owner      int `json:"owner,omitempty"`
	Parent     int `json:"parent"`
	Grandchild int `json:"grandchild"`
}

func TestProcessLeakHelper(t *testing.T) {
	if os.Getenv("WATCHDOG_PROCESS_LEAK_HELPER") != "1" {
		return
	}
	pidFile := os.Getenv("WATCHDOG_PROCESS_LEAK_PID_FILE")
	if pidFile == "" {
		os.Exit(2)
	}
	switch os.Getenv("WATCHDOG_PROCESS_LEAK_MODE") {
	case "runner-owner":
		runLeakRunnerOwner(pidFile)
	case "sleeper":
		for {
			time.Sleep(time.Hour)
		}
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestProcessLeakHelper$")
	cmd.Env = append(os.Environ(), "WATCHDOG_PROCESS_LEAK_MODE=sleeper")
	if err := cmd.Start(); err != nil {
		os.Exit(3)
	}
	pids := leakPIDs{Parent: os.Getpid(), Grandchild: cmd.Process.Pid}
	data, _ := json.Marshal(pids)
	// The parent may observe a newly created file before WriteFile fills it.
	// Publish complete JSON atomically; malformed JSON remains a test failure.
	if err := os.WriteFile(pidFile+".tmp", data, 0o644); err != nil {
		_ = cmd.Process.Kill()
		os.Exit(4)
	}
	if err := os.Rename(pidFile+".tmp", pidFile); err != nil {
		_ = cmd.Process.Kill()
		os.Exit(4)
	}

	if os.Getenv("WATCHDOG_PROCESS_LEAK_PANIC") == "1" {
		panic("intentional helper panic after spawning grandchild")
	}

	for {
		time.Sleep(time.Hour)
	}
}

func TestNoProcessLeak(t *testing.T) {
	t.Run("cancel kills descendants", func(t *testing.T) {
		assertRunnerKillsDescendants(t, false)
	})
	t.Run("helper panic leaves no descendant", func(t *testing.T) {
		assertRunnerKillsDescendants(t, true)
	})
}

func TestNoProcessLeakWhenRunnerOwnerDies(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("kill-on-owner-death is provided by Windows Job Objects")
	}
	assertRunnerOwnerDies(t, "TestProcessLeakHelper")
}

func assertRunnerOwnerDies(t *testing.T, ownerHelper string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(t.TempDir(), "pids.json")
	cmd := exec.Command(exe, "-test.run=^"+ownerHelper+"$")
	cmd.Env = append(os.Environ(),
		"WATCHDOG_PROCESS_LEAK_HELPER=1",
		"WATCHDOG_PROCESS_LEAK_MODE=runner-owner",
		"WATCHDOG_PROCESS_LEAK_PID_FILE="+pidFile,
	)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start runner owner helper: %v", err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	})

	pids := waitForPIDFile(t, pidFile)
	if pids.Parent <= 0 || pids.Grandchild <= 0 {
		t.Fatalf("invalid pids: %+v", pids)
	}
	for _, pid := range []int{pids.Parent, pids.Grandchild} {
		proc, err := os.FindProcess(pid)
		if err != nil {
			t.Fatalf("open fixture pid %d: %v", pid, err)
		}
		t.Cleanup(func() {
			// A failing regression run must also clean up its fixture.
			if proc.Kill() == nil {
				_, _ = proc.Wait()
			}
			_ = proc.Release()
		})
	}

	if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
		t.Fatalf("kill runner owner helper: %v", err)
	}
	_ = cmd.Wait()

	assertPIDGone(t, pids.Parent, 5*time.Second)
	assertPIDGone(t, pids.Grandchild, 5*time.Second)
}

func assertRunnerKillsDescendants(t *testing.T, panicHelper bool) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	pidFile := filepath.Join(t.TempDir(), "pids.json")

	env := append(os.Environ(),
		"WATCHDOG_PROCESS_LEAK_HELPER=1",
		"WATCHDOG_PROCESS_LEAK_PID_FILE="+pidFile,
	)
	if panicHelper {
		env = append(env, "WATCHDOG_PROCESS_LEAK_PANIC=1")
	}

	bus := events.NewBus()
	stop := make(chan struct{})
	defer close(stop)
	drainBus(bus, stop)

	r := NewRunner(RunnerSpec{
		Name:            "leak-guard",
		Source:          events.SrcSupervisor,
		Path:            exe,
		Args:            []string{"-test.run=^TestProcessLeakHelper$"},
		Env:             env,
		StopSignal:      StopKill,
		ShutdownTimeout: 2 * time.Second,
	}, bus, zerolog.Nop())

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()

	pids := waitForPIDFile(t, pidFile)
	if pids.Parent <= 0 || pids.Grandchild <= 0 {
		t.Fatalf("invalid pids: %+v", pids)
	}

	if panicHelper {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatal("panic helper did not exit")
		}
	} else {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("runner returned after cancel: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("runner did not stop after cancel")
		}
	}

	assertPIDGone(t, pids.Parent, 5*time.Second)
	assertPIDGone(t, pids.Grandchild, 5*time.Second)
}

func runLeakRunnerOwner(pidFile string) {
	exe, err := os.Executable()
	if err != nil {
		os.Exit(5)
	}
	bus := events.NewBus()
	stop := make(chan struct{})
	drainBus(bus, stop)

	r := NewRunner(RunnerSpec{
		Name:   "leak-owner",
		Source: events.SrcSupervisor,
		Path:   exe,
		Args:   []string{"-test.run=^TestProcessLeakHelper$"},
		Env: append(os.Environ(),
			"WATCHDOG_PROCESS_LEAK_HELPER=1",
			"WATCHDOG_PROCESS_LEAK_PID_FILE="+pidFile,
			"WATCHDOG_PROCESS_LEAK_MODE=leaf",
		),
		StopSignal:      StopKill,
		ShutdownTimeout: 2 * time.Second,
	}, bus, zerolog.Nop())
	go func() {
		_ = r.Run(context.Background())
		close(stop)
		os.Exit(6)
	}()
	for {
		time.Sleep(time.Hour)
	}
}

func waitForPIDFile(t *testing.T, path string) leakPIDs {
	t.Helper()
	// The owner test starts three processes before it can publish the file.
	// Use the suite's process-start budget, distinct from the exit deadline.
	deadline := time.Now().Add(spawnDeadline)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(path)
		if err == nil {
			var pids leakPIDs
			if err := json.Unmarshal(data, &pids); err != nil {
				t.Fatalf("parse pid file: %v", err)
			}
			return pids
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for pid file %s", path)
	return leakPIDs{}
}

func assertPIDGone(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !pidAlive(pid) {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("pid %d is still alive after %s", pid, timeout)
}
