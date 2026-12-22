//go:build windows

package main

import (
	"context"
	"fmt"

	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/singleton"
)

var (
	modkernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procAttachConsole         = modkernel32.NewProc("AttachConsole")
	procFreeConsole           = modkernel32.NewProc("FreeConsole")
	procSetConsoleCtrlHandler = modkernel32.NewProc("SetConsoleCtrlHandler")
)

// ctrlBreakEvent is CTRL_BREAK_EVENT for GenerateConsoleCtrlEvent. Defined
// locally so the build does not depend on the constant being present in the
// pinned x/sys/windows version.
const ctrlBreakEvent uint32 = 1

// swallowAllCtrl is THIS process's own console control handler. It returns
// TRUE (handled) for every control type so the CTRL_BREAK we broadcast to
// the target's console can't terminate the helper itself.
//
// Why a real handler and not signal.Notify / SetConsoleCtrlHandler(NULL,TRUE):
// empirically (live test 2026-06-06) the helper died with STATUS_CONTROL_C_EXIT
// (0xC000013A) despite both — SetConsoleCtrlHandler(NULL,TRUE) only suppresses
// CTRL_C (not CTRL_BREAK), and Go's signal delivery did not catch the event
// after the FreeConsole/AttachConsole console swap. A handler that returns
// TRUE short-circuits the handler chain before the default terminate action,
// regardless of console state. Created once (NewCallback has a process-wide
// callback budget).
var swallowAllCtrl = windows.NewCallback(func(ctrlType uint32) uintptr {
	return 1 // TRUE — handled; do not run the default (terminate) action
})

// nativeSendCtrlBreak delivers a CTRL_BREAK console event to the target
// watchdog so its Go signal handler (signal.Notify os.Interrupt) runs the
// normal graceful shutdown and the process exits 0 — the exit code that
// lets Windows Terminal auto-close the tab.
//
// We attach to the target's console rather than using taskkill because a
// foreign-console `taskkill /PID` (no /F) has no owned window to WM_CLOSE
// on a windowless ConPTY child and so never delivers a close. A process
// may be attached to only one console at a time, so we FreeConsole first
// (detaching whatever console we inherited from the caller's shell), then
// AttachConsole(target), then broadcast the event to that console.
func nativeSendCtrlBreak(pid int) error {
	// Detach the inherited console (no-op / harmless if we had none).
	procFreeConsole.Call()

	r1, _, err := procAttachConsole.Call(uintptr(pid))
	if r1 == 0 {
		return fmt.Errorf("AttachConsole(%d): %w", pid, err)
	}
	defer procFreeConsole.Call()

	// Install our own swallowing handler so the broadcast below can't kill
	// this helper (the target keeps its own handler and shuts down). Must be
	// registered while attached to the target console, before the event.
	if r, _, err := procSetConsoleCtrlHandler.Call(swallowAllCtrl, 1); r == 0 {
		return fmt.Errorf("SetConsoleCtrlHandler: %w", err)
	}

	// Process-group id 0 = every process sharing the (now target's) console.
	if err := windows.GenerateConsoleCtrlEvent(ctrlBreakEvent, 0); err != nil {
		return fmt.Errorf("GenerateConsoleCtrlEvent: %w", err)
	}
	return nil
}

func defaultFindPIDs(ctx context.Context) ([]int, error) {
	return singleton.OtherInstancePIDs(ctx, "watchdog")
}

func defaultAlive(ctx context.Context, pid int) (bool, error) {
	pids, err := singleton.OtherInstancePIDs(ctx, "watchdog")
	if err != nil {
		return false, err
	}
	for _, p := range pids {
		if p == pid {
			return true, nil
		}
	}
	return false, nil
}
