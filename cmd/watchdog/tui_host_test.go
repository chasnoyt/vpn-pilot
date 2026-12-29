package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"singbox-watchdog/internal/consolehost"
)

func TestTUIHostDecision_PreservesLanguageOnRelaunch(t *testing.T) {
	env := tuiHostEnv{WTPath: "wt.exe", ExePath: "watchdog.exe", Cwd: "."}
	args := []string{"--lang=en", "run", "--config", "config.yaml"}
	got, err := decideTUIHost(args, env)
	if err != nil || !got.Relaunch {
		t.Fatalf("expected relaunch with English selected, got %+v, %v", got, err)
	}
	if !reflect.DeepEqual(got.Args[len(got.Args)-len(args):], args) {
		t.Fatalf("relaunch arguments do not end in %v: %v", args, got.Args)
	}
	if got, err := decideTUIHost([]string{"--lang", "en", "run", "--headless"}, env); err != nil || got.Relaunch {
		t.Fatalf("headless run must not relaunch: %+v, %v", got, err)
	}
}

func TestTUIHostDecision_SkipsNonInteractiveRuns(t *testing.T) {
	env := tuiHostEnv{Mode: "auto", WTPath: `C:\Users\me\AppData\Local\Microsoft\WindowsApps\wt.exe`, ExePath: `C:\app\watchdog.exe`, Cwd: `C:\app`}
	cases := [][]string{
		{"--headless"},
		{"run", "--headless"},
		{"doctor"},
		{"--help"},
	}
	for _, args := range cases {
		decision, err := decideTUIHost(args, env)
		if err != nil {
			t.Fatalf("decideTUIHost(%v) error: %v", args, err)
		}
		if decision.Relaunch {
			t.Fatalf("decideTUIHost(%v) relaunched, want skip", args)
		}
	}
}

func TestTUIHostDecision_SkipsExistingHostOrGuard(t *testing.T) {
	env := tuiHostEnv{Mode: "auto", WTPath: `C:\wt.exe`, ExePath: `C:\app\watchdog.exe`, Cwd: `C:\app`, WTSession: "abc"}
	decision, err := decideTUIHost(nil, env)
	if err != nil || decision.Relaunch {
		t.Fatalf("WT_SESSION decision = %+v err=%v, want skip", decision, err)
	}
	env.WTSession = ""
	env.Relaunched = true
	decision, err = decideTUIHost(nil, env)
	if err != nil || decision.Relaunch {
		t.Fatalf("relaunched decision = %+v err=%v, want skip", decision, err)
	}
}

// 2026-11-17: an elevated agent shell running inside Windows Terminal started
// the pilot with Start-Process; the new conhost window inherited WT_SESSION, the
// pilot skipped the relaunch and drew in the conhost default font.
func TestTUIHostDecision_InheritedWTSessionInConhostStillRelaunches(t *testing.T) {
	env := tuiHostEnv{Mode: "auto", WTPath: `C:\wt.exe`, ExePath: `C:\app\watchdog.exe`, Cwd: `C:\app`,
		WTSession: "inherited", Console: consolehost.ClassicWindow}
	decision, err := decideTUIHost(nil, env)
	if err != nil || !decision.Relaunch {
		t.Fatalf("decision = %+v err=%v, want relaunch into Windows Terminal", decision, err)
	}
	env.Console = consolehost.PseudoConsole
	decision, err = decideTUIHost(nil, env)
	if err != nil || decision.Relaunch {
		t.Fatalf("WT tab decision = %+v err=%v, want skip", decision, err)
	}
}

func TestTUIHostDecision_SelectsWindowsTerminalInAuto(t *testing.T) {
	env := tuiHostEnv{Mode: "auto", WTPath: `C:\Users\me\AppData\Local\Microsoft\WindowsApps\wt.exe`, ExePath: `C:\Program Files\Watchdog\watchdog.exe`, Cwd: `E:\Projects\vpn app`}
	decision, err := decideTUIHost([]string{"--config", `E:\cfg files\config.yaml`}, env)
	if err != nil {
		t.Fatalf("decideTUIHost error: %v", err)
	}
	if !decision.Relaunch {
		t.Fatalf("decision = %+v, want relaunch", decision)
	}
	want := []string{
		"--window", "new",
		"new-tab",
		"--title", "VPN Pilot",
		"--startingDirectory", env.Cwd,
		env.ExePath,
		"--config", `E:\cfg files\config.yaml`,
	}
	if !reflect.DeepEqual(decision.Args, want) {
		t.Fatalf("wt args = %#v, want %#v", decision.Args, want)
	}
}

func TestTUIHostDecision_UsesExistingWindowsTerminalWindow(t *testing.T) {
	env := tuiHostEnv{Mode: "auto", WTPath: `C:\wt.exe`, WTRunning: true, ExePath: `C:\app\watchdog.exe`, Cwd: `C:\app`}
	decision, err := decideTUIHost([]string{"--config", `C:\app\config.yaml`}, env)
	if err != nil {
		t.Fatalf("decideTUIHost error: %v", err)
	}
	if !decision.Relaunch {
		t.Fatalf("decision = %+v, want relaunch", decision)
	}
	if len(decision.Args) < 2 || decision.Args[0] != "--window" || decision.Args[1] != "0" {
		t.Fatalf("wt args = %#v, want existing window target --window 0", decision.Args)
	}
}

func TestTUIHostDecision_WTModeRequiresWindowsTerminal(t *testing.T) {
	env := tuiHostEnv{Mode: "wt", LookupErr: errors.New("not found"), ExePath: `C:\app\watchdog.exe`, Cwd: `C:\app`}
	_, err := decideTUIHost(nil, env)
	if err == nil || !strings.Contains(err.Error(), "Windows Terminal") {
		t.Fatalf("error = %v, want Windows Terminal message", err)
	}
}

func TestTUIHostDecision_CurrentModeDisablesRelaunch(t *testing.T) {
	env := tuiHostEnv{Mode: "current", WTPath: `C:\wt.exe`, ExePath: `C:\app\watchdog.exe`, Cwd: `C:\app`}
	decision, err := decideTUIHost(nil, env)
	if err != nil || decision.Relaunch {
		t.Fatalf("decision = %+v err=%v, want current host skip", decision, err)
	}
}

func TestTUIHostDecision_ASCIIFlagDisablesRelaunch(t *testing.T) {
	env := tuiHostEnv{Mode: "auto", WTPath: `C:\wt.exe`, ExePath: `C:\app\watchdog.exe`, Cwd: `C:\app`}
	for _, args := range [][]string{
		{"--ascii"},
		{"run", "--ascii"},
		{"--ascii=true"},
	} {
		decision, err := decideTUIHost(args, env)
		if err != nil || decision.Relaunch {
			t.Fatalf("decideTUIHost(%v) = %+v err=%v, want ASCII skip", args, decision, err)
		}
		if !strings.Contains(decision.Reason, "ASCII") {
			t.Fatalf("reason = %q, want ASCII reason", decision.Reason)
		}
	}
}

func TestASCIIFlagRequestedFalseDoesNotDisableRelaunch(t *testing.T) {
	if asciiTUIFlagRequested([]string{"--ascii=false"}) {
		t.Fatal("--ascii=false should not request ASCII mode")
	}
	if asciiTUIFlagRequested([]string{"run", "--ascii=0"}) {
		t.Fatal("--ascii=0 should not request ASCII mode")
	}
}
