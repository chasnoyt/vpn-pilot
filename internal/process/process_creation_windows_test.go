//go:build windows

package process

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/events"
)

func TestNoProcessLeakWhenOwnerDiesDuringCreation(t *testing.T) {
	assertRunnerOwnerDies(t, "TestRunnerCreationOwnerHelper")
}

func TestRunnerCreationOwnerHelper(t *testing.T) {
	if os.Getenv("WATCHDOG_PROCESS_LEAK_HELPER") != "1" {
		return
	}
	createRunnerProcess = func(exe, argv *uint16, proc, thread *windows.SecurityAttributes, inherit bool,
		flags uint32, env, dir *uint16, startup *windows.StartupInfo, pi *windows.ProcessInformation) error {
		err := windows.CreateProcess(exe, argv, proc, thread, inherit, flags, env, dir, startup, pi)
		if err != nil {
			return err
		}
		// The fixture can now start its own child, but its owner is held
		// before it could do any post-creation bookkeeping or job assignment.
		for {
			time.Sleep(time.Hour)
		}
	}
	runLeakRunnerOwner(os.Getenv("WATCHDOG_PROCESS_LEAK_PID_FILE"))
}

func TestRunnerWindowsLaunchContract(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	image, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "test child.exe"), image, 0o700); err != nil {
		t.Fatal(err)
	}
	arg := `данные "с пробелом"\`
	bus := events.NewBus()
	r := NewRunner(RunnerSpec{
		Name: "launch-contract",
		Path: "./test child",
		Dir:  dir,
		Args: []string{"-test.run=^TestRunnerWindowsLaunchHelper$", "--", arg, dir},
		Env:  []string{"VPN_PILOT_RUNNER_FIXTURE=" + arg},
	}, bus, zerolog.Nop())
	var exit *exec.ExitError
	if err := r.Run(t.Context()); !errors.As(err, &exit) || exit.ExitCode() != 23 {
		t.Fatalf("Run returned %v, want the fixture's exit code 23", err)
	}

	var out, stderr bool
	for len(bus.Logs) > 0 {
		line := <-bus.Logs
		out = out || strings.Contains(line.Msg, "runner fixture stdout")
		stderr = stderr || strings.Contains(line.Msg, "runner fixture stderr")
	}
	if !out || !stderr {
		t.Fatalf("runner did not forward both streams (stdout=%t, stderr=%t)", out, stderr)
	}
}

func TestRunnerWindowsLaunchHelper(t *testing.T) {
	value := os.Getenv("VPN_PILOT_RUNNER_FIXTURE")
	if value == "" {
		return
	}
	dir, err := os.Getwd()
	if err != nil || len(os.Args) != 5 || os.Args[3] != value || !strings.EqualFold(dir, os.Args[4]) {
		t.Fatal("runner did not pass the expected arguments, environment and working directory")
	}
	if _, err := os.Stdin.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("stdin read = %v, want EOF", err)
	}
	fmt.Fprintln(os.Stdout, "runner fixture stdout")
	fmt.Fprintln(os.Stderr, "runner fixture stderr")
	os.Exit(23)
}
