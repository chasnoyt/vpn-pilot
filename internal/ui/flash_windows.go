//go:build windows

package ui

import (
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// FlashWindowEx constants — verbatim from winuser.h.
const (
	flashwStop      = 0x00000000
	flashwAll       = 0x00000003 // FLASHW_CAPTION | FLASHW_TRAY
	flashwTimernofg = 0x0000000C // keep flashing until the window comes to the foreground
)

type flashwInfo struct {
	CbSize    uint32
	Hwnd      windows.Handle
	DwFlags   uint32
	UCount    uint32
	DwTimeout uint32
}

var (
	flashOnce        sync.Once
	flashWindowExPtr *windows.LazyProc
	getConsoleWndPtr *windows.LazyProc
)

func loadFlashProcs() {
	user32 := windows.NewLazySystemDLL("user32.dll")
	kernel32 := windows.NewLazySystemDLL("kernel32.dll")
	flashWindowExPtr = user32.NewProc("FlashWindowEx")
	getConsoleWndPtr = kernel32.NewProc("GetConsoleWindow")
}

// flashAttention causes the console window (or its taskbar entry, or — under a
// hosting terminal — the host's tab) to blink. Edge-triggered by the caller.
// Best-effort: silently no-ops when the proc can't be resolved or no console
// window exists (e.g. headless service mode).
func flashAttention() {
	flashOnce.Do(loadFlashProcs)
	if flashWindowExPtr == nil || getConsoleWndPtr == nil {
		return
	}
	hwndRaw, _, _ := getConsoleWndPtr.Call()
	if hwndRaw == 0 {
		return
	}
	fi := flashwInfo{
		Hwnd:      windows.Handle(hwndRaw),
		DwFlags:   flashwAll | flashwTimernofg,
		UCount:    5,
		DwTimeout: 0,
	}
	fi.CbSize = uint32(unsafe.Sizeof(fi))
	flashWindowExPtr.Call(uintptr(unsafe.Pointer(&fi)))
}
