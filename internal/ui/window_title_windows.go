//go:build windows

package ui

import (
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procGetConsoleTitle = kernel32.NewProc("GetConsoleTitleW")
	procSetConsoleTitle = kernel32.NewProc("SetConsoleTitleW")
)

func beginWindowTitleSessionPlatform(title string) func() {
	if os.Getenv("WT_SESSION") == "" {
		return func() {}
	}
	previous, ok := currentConsoleTitle()
	setConsoleTitle(title)
	if !ok {
		return func() {}
	}
	return func() {
		setConsoleTitle(previous)
	}
}

func currentConsoleTitle() (string, bool) {
	const maxTitle = 1024
	buf := make([]uint16, maxTitle)
	r1, _, _ := procGetConsoleTitle.Call(
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(len(buf)),
	)
	if r1 == 0 {
		return "", false
	}
	n := int(r1)
	if n > len(buf) {
		n = len(buf)
	}
	return windows.UTF16ToString(buf[:n]), true
}

func setConsoleTitle(title string) {
	ptr, err := windows.UTF16PtrFromString(title)
	if err != nil {
		return
	}
	procSetConsoleTitle.Call(uintptr(unsafe.Pointer(ptr)))
}
