//go:build windows

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/singleton"
)

const (
	smokeWatchdogArg  = "--pilot-smoke-watchdog"
	smokeEngineConfig = "smoke-engine.json"
	smokeEngineReady  = "smoke sing-box fixture ready"
	smokeStartByte    = 'S'
)

var smokeExe string

// TestMain re-enters the real CLI in a separate process for smoke tests.
// The live-log tripwire (B140) labels everything logged by a test process
// and fails the package if the label shows up in the live watchdog log.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == smokeWatchdogArg {
		// EOF before admission to the parent's Job Object means the CLI
		// must never start, including when the test parent dies.
		var start [1]byte
		if _, err := io.ReadFull(os.Stdin, start[:]); err != nil || start[0] != smokeStartByte {
			os.Exit(1)
		}
		killOlderInstances = func(context.Context, singleton.LogFn) {}
		os.Args = append(os.Args[:1], os.Args[2:]...)
		main()
		os.Exit(0)
	}
	if len(os.Args) == 4 && os.Args[1] == "run" && os.Args[2] == "-c" && filepath.Base(os.Args[3]) == smokeEngineConfig {
		fmt.Fprintln(os.Stdout, smokeEngineReady)
		for {
			time.Sleep(time.Hour)
		}
	}

	dir, err := os.MkdirTemp("", "vpn-pilot-smoke-*")
	if err != nil {
		fmt.Fprintln(os.Stderr, "smoke: create executable directory:", err)
		os.Exit(1)
	}
	smokeExe, err = copySmokeExecutable(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		fmt.Fprintln(os.Stderr, "smoke: copy test executable:", err)
		os.Exit(1)
	}
	session := fmt.Sprintf("go-test-%d-%d", os.Getpid(), time.Now().UnixNano())
	os.Setenv(logger.TestSessionEnv, session)
	liveLogs := snapshotLogs(liveLogCandidates(repoRootDir()))

	code := m.Run()

	if problems := checkLiveLogWrites(liveLogs, session); len(problems) > 0 {
		fmt.Fprintln(os.Stderr, "")
		fmt.Fprintln(os.Stderr, "FAIL: a test in this package wrote into a live watchdog log (B140).")
		fmt.Fprintln(os.Stderr, "Forensic logs must carry live evidence only: point the test's logging.file at t.TempDir()")
		fmt.Fprintln(os.Stderr, "and never load the machine's config.yaml — its logging.file is absolute, so setting cmd.Dir")
		fmt.Fprintln(os.Stderr, "does not protect the log. Offending lines:")
		for _, p := range problems {
			fmt.Fprintln(os.Stderr, "  "+p)
		}
		if code == 0 {
			code = 1
		}
	}
	if err := os.RemoveAll(dir); err != nil {
		fmt.Fprintln(os.Stderr, "smoke: remove executable directory:", err)
		code = 1
	}
	os.Exit(code)
}

// Guard lock files and the recovery journal are relative to the executable,
// even if a caller builds the test binary in the live installation directory.
func copySmokeExecutable(dir string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	source, err := os.Open(exe)
	if err != nil {
		return "", err
	}
	defer source.Close()
	path := filepath.Join(dir, filepath.Base(exe))
	target, err := os.Create(path)
	if err != nil {
		return "", err
	}
	_, copyErr := io.Copy(target, source)
	closeErr := target.Close()
	if copyErr != nil {
		return "", copyErr
	}
	return path, closeErr
}

func TestSmoke_HelpFlag(t *testing.T) {
	out, err := startSmokeWatchdog(t, t.TempDir(), "--help").wait(t)
	if err != nil {
		t.Fatalf("--help: exit error: %v\noutput:\n%s", err, out)
	}
	if !strings.Contains(out, "watchdog") {
		t.Errorf("--help should mention 'watchdog'; got:\n%s", out)
	}
	if strings.Contains(out, "watchdog doctor") {
		t.Errorf("--help should not list removed doctor subcommand; got:\n%s", out)
	}
}

func TestSmoke_DoctorSubcommandRemoved(t *testing.T) {
	out, err := startSmokeWatchdog(t, t.TempDir(), "doctor").wait(t)
	if exitCodeOf(err) != 2 {
		t.Fatalf("removed doctor subcommand: want exit 2, got %d\noutput:\n%s", exitCodeOf(err), out)
	}
	if !strings.Contains(out, "unknown subcommand: doctor") {
		t.Fatalf("removed doctor subcommand should be reported as unknown; output:\n%s", out)
	}
}

func TestSmoke_HeadlessStartsAndStaysAlive(t *testing.T) {
	dir := t.TempDir()
	child := startSmokeWatchdog(t, dir, "--headless", "--no-doctor", "--config", smokeConfig(t, dir, smokeExe))
	waitForSmokeEngine(t, child, filepath.Join(dir, "watchdog.log"))
	if active := child.activeProcesses(t); active < 2 {
		t.Fatalf("expected watchdog and its sing-box fixture to be alive, job has %d processes", active)
	}

	// Kill only the owner. Its Runner job must reap the fixture before the
	// outer smoke job's cleanup runs, as it would on an unexpected exit.
	if err := child.cmd.Process.Kill(); err != nil {
		t.Fatalf("stop smoke watchdog owner: %v", err)
	}
	child.wait(t)
	child.requireEmptyJob(t)
}

// The fixture has no adapters, routes, proxy ports or NRPT rules. Manual
// mode uses a local engine config and avoids discovering VPN profiles.
func smokeConfig(t *testing.T, dir, engine string) string {
	t.Helper()
	engineConfig := filepath.Join(dir, smokeEngineConfig)
	if err := os.WriteFile(engineConfig, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	content := fmt.Sprintf(`singbox:
  path: %q
  config: %q
  config_mode: manual
  cleanup: off
clash_api:
  enabled: false
supervisor:
  route_arbitration: disabled
  offline_gate: off
logging:
  file: %q
`, filepath.ToSlash(engine), filepath.ToSlash(engineConfig), filepath.ToSlash(filepath.Join(dir, "watchdog.log")))

	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSmoke_HeadlessNoConfig(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "nonexistent.yaml")
	// The fatal path writes watchdog-crash.log in the process cwd (B92).
	out, err := startSmokeWatchdog(t, dir, "--headless", "--config", missing).wait(t)
	if exitCodeOf(err) != 1 {
		t.Fatalf("--headless with missing config: want exit 1, got %d\n%s", exitCodeOf(err), out)
	}
	if !strings.Contains(out, "wizard") && !strings.Contains(out, "config.example") {
		t.Fatalf("output should mention 'wizard' or 'config.example'; got:\n%s", out)
	}
}

func TestSmoke_HeadlessMissingBinaryFails(t *testing.T) {
	dir := t.TempDir()
	configPath := smokeConfig(t, dir, filepath.Join(dir, "missing-sing-box.exe"))
	out, err := startSmokeWatchdog(t, dir, "--headless", "--config", configPath).wait(t)
	if exitCodeOf(err) != 1 {
		t.Fatalf("--headless with missing sing-box: want exit 1, got %d\n%s", exitCodeOf(err), out)
	}
	if !strings.Contains(out, "doctor") {
		t.Fatalf("output should mention 'doctor'; got:\n%s", out)
	}
}

// exitCodeOf returns the integer exit code from an *exec.ExitError.
func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return -1
}

// The test-session stamp must reach the child's log for B140's tripwire
// to detect a stray write into the live log.
func TestSmoke_ChildLogLinesCarryTheTestSessionStamp(t *testing.T) {
	session := os.Getenv(logger.TestSessionEnv)
	if session == "" {
		t.Fatal("TestMain must set " + logger.TestSessionEnv + " before the tests run")
	}
	dir := t.TempDir()
	child := startSmokeWatchdog(t, dir, "--headless", "--no-doctor", "--config", smokeConfig(t, dir, smokeExe))
	line := waitForSmokeEngine(t, child, filepath.Join(dir, "watchdog.log"))
	if !strings.Contains(line, session) {
		t.Fatalf("child log line is missing the %s stamp: %s", logger.TestSessionEnv, line)
	}
}

func waitForSmokeEngine(t *testing.T, child *smokeWatchdog, path string) string {
	t.Helper()
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(smokeTimeout)
	defer deadline.Stop()
	for {
		data, err := os.ReadFile(path)
		if err != nil && !os.IsNotExist(err) {
			t.Fatalf("read smoke log: %v", err)
		}
		for _, line := range strings.SplitAfter(string(data), "\n") {
			if strings.HasSuffix(line, "\n") && strings.Contains(line, smokeEngineReady) {
				return line
			}
		}
		select {
		case <-child.done:
			t.Fatalf("smoke watchdog exited before sing-box was ready: %v\n%s", child.err, child.output.String())
		case <-deadline.C:
			t.Fatalf("sing-box fixture did not log readiness in %s:\n%s", path, data)
		case <-ticker.C:
		}
	}
}
