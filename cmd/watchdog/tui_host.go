package main

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"singbox-watchdog/internal/consolehost"
	"singbox-watchdog/internal/winproc"
)

const (
	envTUIHost           = "WATCHDOG_TUI_HOST"
	envTUIHostActive     = "WATCHDOG_TUI_HOST_ACTIVE"
	envTUIHostReason     = "WATCHDOG_TUI_HOST_REASON"
	envTUIHostRelaunched = "WATCHDOG_TUI_HOST_RELAUNCHED"
	envTUISpinner        = "WATCHDOG_TUI_SPINNER"
	envWTSession         = "WT_SESSION"
)

type tuiHostDecision struct {
	Relaunch bool
	WTPath   string
	Args     []string
	Reason   string
}

type tuiHostEnv struct {
	Mode       string
	Relaunched bool
	WTSession  string
	Console    consolehost.Kind
	WTPath     string
	WTRunning  bool
	LookupErr  error
	ExePath    string
	Cwd        string
}

var (
	lookPathFn        = exec.LookPath
	executableFn      = os.Executable
	getwdFn           = os.Getwd
	wtRunningFn       = windowsTerminalRunning
	startWTLauncherFn = startWTLauncher
	consoleKindFn     = consolehost.Detect
)

func maybeRelaunchInteractiveTUI(originalArgs []string) (bool, error) {
	env, err := loadTUIHostEnv()
	if err != nil {
		return false, err
	}
	decision, err := decideTUIHost(originalArgs, env)
	if err != nil || !decision.Relaunch {
		if decision.Reason != "" {
			_ = os.Setenv(envTUIHostReason, decision.Reason)
		}
		return false, err
	}
	if err := startWTLauncherFn(decision.WTPath, decision.Args); err != nil {
		return false, fmt.Errorf("launch Windows Terminal: %w", err)
	}
	return true, nil
}

func loadTUIHostEnv() (tuiHostEnv, error) {
	exePath, err := executableFn()
	if err != nil {
		return tuiHostEnv{}, fmt.Errorf("resolve executable: %w", err)
	}
	cwd, err := getwdFn()
	if err != nil {
		return tuiHostEnv{}, fmt.Errorf("resolve working directory: %w", err)
	}
	wtPath, lookupErr := lookPathFn("wt.exe")
	return tuiHostEnv{
		Mode:       os.Getenv(envTUIHost),
		Relaunched: os.Getenv(envTUIHostRelaunched) == "1",
		WTSession:  os.Getenv(envWTSession),
		Console:    consoleKindFn(),
		WTPath:     wtPath,
		WTRunning:  wtRunningFn(),
		LookupErr:  lookupErr,
		ExePath:    exePath,
		Cwd:        cwd,
	}, nil
}

func decideTUIHost(originalArgs []string, env tuiHostEnv) (tuiHostDecision, error) {
	_, runArgs, err := splitLanguageFlag(originalArgs)
	if err != nil {
		return tuiHostDecision{}, err
	}
	mode := strings.ToLower(strings.TrimSpace(env.Mode))
	if mode == "" {
		mode = "auto"
	}
	switch mode {
	case "auto", "current", "wt":
	default:
		return tuiHostDecision{}, fmt.Errorf("%s must be auto, current, or wt", envTUIHost)
	}
	if mode == "current" {
		return tuiHostDecision{Reason: "current host requested"}, nil
	}
	if asciiTUIFlagRequested(runArgs) {
		return tuiHostDecision{Reason: "ASCII TUI requested"}, nil
	}
	if env.Relaunched {
		return tuiHostDecision{Reason: "already relaunched"}, nil
	}
	// WT_SESSION is inherited by a conhost window opened from a WT shell
	// (Start-Process): trust it only when the console is not a classic window.
	if consolehost.InWindowsTerminal(env.WTSession, env.Console) {
		return tuiHostDecision{Reason: "already in Windows Terminal"}, nil
	}
	if !isInteractiveRunArgs(runArgs) {
		return tuiHostDecision{Reason: "not an interactive TUI run"}, nil
	}
	if env.WTPath == "" {
		if mode == "wt" {
			return tuiHostDecision{}, fmt.Errorf("Windows Terminal (wt.exe) was requested via %s=wt but was not found on PATH: %v", envTUIHost, env.LookupErr)
		}
		return tuiHostDecision{Reason: "Windows Terminal not found"}, nil
	}
	return tuiHostDecision{
		Relaunch: true,
		WTPath:   env.WTPath,
		Args:     buildWTArgs(env.ExePath, env.Cwd, originalArgs, env.WTRunning),
		Reason:   "Windows Terminal available",
	}, nil
}

func isInteractiveRunArgs(args []string) bool {
	sub, rest := splitSubcommand(args)
	switch sub {
	case "", "run":
	default:
		return false
	}
	for _, arg := range rest {
		switch arg {
		case "-headless", "--headless", "-h", "--help":
			return false
		}
		if strings.HasPrefix(arg, "-headless=") || strings.HasPrefix(arg, "--headless=") {
			if strings.HasSuffix(arg, "=true") || strings.HasSuffix(arg, "=1") {
				return false
			}
		}
	}
	return true
}

func asciiTUIFlagRequested(args []string) bool {
	_, rest := splitSubcommand(args)
	for _, arg := range rest {
		switch arg {
		case "-ascii", "--ascii":
			return true
		case "-ascii=false", "--ascii=false", "-ascii=0", "--ascii=0":
			return false
		}
		if strings.HasPrefix(arg, "-ascii=") || strings.HasPrefix(arg, "--ascii=") {
			value := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(arg, "-ascii="), "--ascii="))
			return value != "false" && value != "0"
		}
	}
	return false
}

func forceASCIITUI() {
	_ = os.Setenv(envTUIHost, "current")
	_ = os.Setenv(envTUISpinner, "ascii")
	_ = os.Setenv(envTUIHostReason, "ASCII TUI requested")
}

func buildWTArgs(exePath, cwd string, originalArgs []string, wtRunning bool) []string {
	windowTarget := "new"
	if wtRunning {
		windowTarget = "0"
	}
	args := []string{
		"--window", windowTarget,
		"new-tab",
		"--title", "VPN Pilot",
		"--startingDirectory", cwd,
		exePath,
	}
	args = append(args, originalArgs...)
	return args
}

func windowsTerminalRunning() bool {
	// In-process, not tasklist: this runs before the TUI is up, and a child a
	// stalled host never finishes would leave the pilot not starting.
	procs, err := winproc.SnapshotNames()
	if err != nil {
		return false
	}
	for _, p := range procs {
		if p.Name == "windowsterminal" {
			return true
		}
	}
	return false
}

func startWTLauncher(wtPath string, args []string) error {
	cmd := exec.Command(wtPath, args...)
	cmd.Env = append(os.Environ(), envTUIHostRelaunched+"=1", envTUIHostActive+"=wt")
	return cmd.Start()
}
