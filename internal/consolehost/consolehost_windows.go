//go:build windows

package consolehost

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	kernel32             = windows.NewLazySystemDLL("kernel32.dll")
	user32               = windows.NewLazySystemDLL("user32.dll")
	gdi32                = windows.NewLazySystemDLL("gdi32.dll")
	procGetConsoleWindow = kernel32.NewProc("GetConsoleWindow")
	procGetClassName     = user32.NewProc("GetClassNameW")
	procIsWindowVisible  = user32.NewProc("IsWindowVisible")
	procCreateCompatDC   = gdi32.NewProc("CreateCompatibleDC")
	procDeleteDC         = gdi32.NewProc("DeleteDC")
	procCreateFont       = gdi32.NewProc("CreateFontW")
	procSelectObject     = gdi32.NewProc("SelectObject")
	procDeleteObject     = gdi32.NewProc("DeleteObject")
	procGetTextFace      = gdi32.NewProc("GetTextFaceW")
	procGetGlyphIndices  = gdi32.NewProc("GetGlyphIndicesW")
)

// Measured 2026-11-17 (Windows 10 19045): a Start-Process conhost window
// reports class "ConsoleWindowClass", visible; a ConPTY child (the mechanism
// Windows Terminal uses) reports "PseudoConsoleWindow", not visible.
const (
	classicWindowClass = "ConsoleWindowClass"
	pseudoWindowClass  = "PseudoConsoleWindow"
)

// Detect classifies the console attached to this process.
func Detect() Kind {
	if procGetConsoleWindow.Find() != nil {
		return Unknown
	}
	hwnd, _, _ := procGetConsoleWindow.Call()
	if hwnd == 0 {
		return Unknown
	}
	return classify(windowClass(hwnd), windowVisible(hwnd))
}

func classify(class string, visible bool) Kind {
	switch {
	case class == classicWindowClass && visible:
		return ClassicWindow
	case class == pseudoWindowClass:
		return PseudoConsole
	default:
		return Unknown
	}
}

func windowClass(hwnd uintptr) string {
	buf := make([]uint16, 256)
	n, _, _ := procGetClassName.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

func windowVisible(hwnd uintptr) bool {
	r, _, _ := procIsWindowVisible.Call(hwnd)
	return r != 0
}

// MissingGlyphs returns the runes of s that the installed font face lacks,
// asked through GDI (GetGlyphIndicesW with GGI_MARK_NONEXISTING_GLYPHS).
// ok is false when the answer is not trustworthy: GDI unavailable, or the
// font mapper substituted another face because face is not installed.
// Classic conhost draws missing glyphs as boxes (no font fallback).
func MissingGlyphs(face, s string) (missing []rune, ok bool) {
	if face == "" || s == "" {
		return nil, false
	}
	if procCreateFont.Find() != nil || procGetGlyphIndices.Find() != nil {
		return nil, false
	}
	dc, _, _ := procCreateCompatDC.Call(0)
	if dc == 0 {
		return nil, false
	}
	defer procDeleteDC.Call(dc)
	facePtr, err := windows.UTF16PtrFromString(face)
	if err != nil {
		return nil, false
	}
	const (
		fwNormal       = 400
		defaultCharset = 1
	)
	font, _, _ := procCreateFont.Call(
		uintptr(16), 0, 0, 0, fwNormal, 0, 0, 0, defaultCharset, 0, 0, 0, 0,
		uintptr(unsafe.Pointer(facePtr)))
	if font == 0 {
		return nil, false
	}
	defer procDeleteObject.Call(font)
	old, _, _ := procSelectObject.Call(dc, font)
	defer procSelectObject.Call(dc, old)

	got := make([]uint16, 64)
	n, _, _ := procGetTextFace.Call(dc, uintptr(len(got)), uintptr(unsafe.Pointer(&got[0])))
	if n == 0 || !strings.EqualFold(windows.UTF16ToString(got), face) {
		return nil, false
	}

	runes := []rune(s)
	text := windows.StringToUTF16(s) // NUL-terminated; BMP runes only here
	text = text[:len(text)-1]
	if len(text) != len(runes) {
		return nil, false // surrogate pairs: indices would not line up
	}
	const ggiMarkNonexistingGlyphs = 1
	idx := make([]uint16, len(text))
	r, _, _ := procGetGlyphIndices.Call(dc,
		uintptr(unsafe.Pointer(&text[0])), uintptr(len(text)),
		uintptr(unsafe.Pointer(&idx[0])), ggiMarkNonexistingGlyphs)
	if r == 0xFFFFFFFF { // GDI_ERROR
		return nil, false
	}
	for i, g := range idx {
		if g == 0xFFFF {
			missing = append(missing, runes[i])
		}
	}
	return missing, true
}
