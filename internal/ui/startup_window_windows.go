//go:build windows

package ui

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32                     = windows.NewLazySystemDLL("kernel32.dll")
	procSetConsoleScreenBuffSize = kernel32.NewProc("SetConsoleScreenBufferSize")
	procSetConsoleWindowInfo     = kernel32.NewProc("SetConsoleWindowInfo")
)

func prepareStartupWindow(width, height int) {
	if width <= 0 || height <= 0 {
		return
	}
	PrepareTerminalForTUI()
	prepareStartupWindowWin32(width, height)
	// Windows Terminal understands this xterm-style resize request, while
	// classic conhost can print unsupported escapes literally. Restrict the
	// sequence to Windows Terminal — WT_SESSION and not a conhost window that
	// merely inherited it.
	if CurrentTerminalDiagnostics().InWindowsTerminal() {
		_, _ = fmt.Fprintf(os.Stdout, "\x1b[8;%d;%dt", height, width)
	}
}

func prepareStartupWindowWin32(width, height int) {
	out, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	if err != nil || out == windows.InvalidHandle {
		return
	}
	var info windows.ConsoleScreenBufferInfo
	if err := windows.GetConsoleScreenBufferInfo(out, &info); err != nil {
		return
	}

	currentW := int(info.Window.Right - info.Window.Left + 1)
	currentH := int(info.Window.Bottom - info.Window.Top + 1)
	if currentW >= width && currentH >= height {
		return
	}

	targetW := minInt(width, int(info.MaximumWindowSize.X))
	targetH := minInt(height, int(info.MaximumWindowSize.Y))
	if targetW <= currentW && targetH <= currentH {
		return
	}

	buffer := windows.Coord{
		X: int16(maxInt(int(info.Size.X), targetW)),
		Y: int16(maxInt(int(info.Size.Y), targetH)),
	}
	_, _, _ = procSetConsoleScreenBuffSize.Call(uintptr(out), coordArg(buffer))

	rect := windows.SmallRect{
		Left:   info.Window.Left,
		Top:    info.Window.Top,
		Right:  info.Window.Left + int16(targetW) - 1,
		Bottom: info.Window.Top + int16(targetH) - 1,
	}
	_, _, _ = procSetConsoleWindowInfo.Call(uintptr(out), uintptr(1), uintptr(unsafe.Pointer(&rect)))
}

func coordArg(c windows.Coord) uintptr {
	return uintptr(uint32(uint16(c.X)) | uint32(uint16(c.Y))<<16)
}
