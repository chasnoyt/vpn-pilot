//go:build windows

package ui

import (
	"fmt"
	"os"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/consolehost"
)

const (
	lfFaceSize         = 32
	fontFamilyTrueType = 0x00000036
	fontWeightNormal   = 400
	fontTargetHeight   = 18
	vtProcessingFlag   = windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING
)

var (
	procGetCurrentConsoleFontEx = kernel32.NewProc("GetCurrentConsoleFontEx")
	procSetCurrentConsoleFontEx = kernel32.NewProc("SetCurrentConsoleFontEx")
)

type consoleFontInfoEx struct {
	cbSize     uint32
	nFont      uint32
	dwFontSize windows.Coord
	fontFamily uint32
	fontWeight uint32
	faceName   [lfFaceSize]uint16
}

func prepareTerminalForTUI() TerminalDiagnostics {
	diag := TerminalDiagnostics{}
	if cp, err := windows.GetConsoleCP(); err == nil {
		diag.InputCPBefore = cp
	}
	if cp, err := windows.GetConsoleOutputCP(); err == nil {
		diag.OutputCPBefore = cp
	}
	if err := windows.SetConsoleOutputCP(utf8CodePage); err != nil {
		diag.SetOutputErr = err.Error()
	}
	if err := windows.SetConsoleCP(utf8CodePage); err != nil {
		diag.SetInputErr = err.Error()
	}
	if cp, err := windows.GetConsoleCP(); err == nil {
		diag.InputCPAfter = cp
	}
	if cp, err := windows.GetConsoleOutputCP(); err == nil {
		diag.OutputCPAfter = cp
	}
	prepareVTMode(windows.STD_OUTPUT_HANDLE, &diag.StdoutVTBefore, &diag.StdoutVTAfter, &diag.SetStdoutVTErr)
	prepareVTMode(windows.STD_ERROR_HANDLE, &diag.StderrVTBefore, &diag.StderrVTAfter, &diag.SetStderrVTErr)
	// A classic conhost window is ours to style even when it inherited
	// WT_SESSION from the shell that opened it (consolehost).
	diag.Console = consolehost.Detect()
	if !consolehost.InWindowsTerminal(os.Getenv("WT_SESSION"), diag.Console) {
		prepareConsoleFont(&diag)
		diag.RampGlyphsMissing = missingRampGlyphs(diag.FontAfter)
	}
	return diag
}

// missingRampGlyphs asks the applied console font for the sparkline 1/8
// ramp; "" when the font has all of it or the answer is unknown.
func missingRampGlyphs(face string) string {
	missing, ok := consolehost.MissingGlyphs(face, sparklineLevelsUnicode)
	if !ok {
		return ""
	}
	return string(missing)
}

func prepareVTMode(stdHandle uint32, before, after *uint32, errSlot *string) {
	handle, err := windows.GetStdHandle(stdHandle)
	if err != nil || handle == windows.InvalidHandle {
		*errSlot = fmt.Sprintf("get handle: %v", err)
		return
	}
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		*errSlot = err.Error()
		return
	}
	*before = mode
	next := mode | vtProcessingFlag
	if err := windows.SetConsoleMode(handle, next); err != nil {
		*errSlot = err.Error()
		return
	}
	if err := windows.GetConsoleMode(handle, &mode); err == nil {
		*after = mode
	} else {
		*after = next
	}
}

func prepareConsoleFont(diag *TerminalDiagnostics) {
	handle, err := windows.GetStdHandle(windows.STD_OUTPUT_HANDLE)
	if err != nil || handle == windows.InvalidHandle {
		diag.SetFontErr = fmt.Sprintf("get handle: %v", err)
		return
	}
	info, ok, err := getConsoleFont(handle)
	if err != nil {
		diag.SetFontErr = err.Error()
		return
	}
	if ok {
		diag.FontBefore = fontFaceName(info)
	}
	for _, face := range []string{"Cascadia Mono", "Consolas"} {
		next := info
		if !ok {
			next = consoleFontInfoEx{
				dwFontSize: windows.Coord{X: 0, Y: fontTargetHeight},
				fontFamily: fontFamilyTrueType,
				fontWeight: fontWeightNormal,
			}
		}
		setFontFaceName(&next, face)
		if next.dwFontSize.Y <= 0 {
			next.dwFontSize.Y = fontTargetHeight
		}
		if next.fontFamily == 0 {
			next.fontFamily = fontFamilyTrueType
		}
		if next.fontWeight == 0 {
			next.fontWeight = fontWeightNormal
		}
		if err := setConsoleFont(handle, next); err == nil {
			after, afterOK, afterErr := getConsoleFont(handle)
			if afterErr == nil && afterOK {
				diag.FontAfter = fontFaceName(after)
			} else {
				diag.FontAfter = face
			}
			if strings.EqualFold(diag.FontAfter, face) {
				diag.SetFontErr = ""
				return
			}
			diag.SetFontErr = "console host did not apply " + face
			continue
		} else {
			diag.SetFontErr = err.Error()
		}
	}
}

func getConsoleFont(handle windows.Handle) (consoleFontInfoEx, bool, error) {
	info := consoleFontInfoEx{cbSize: uint32(unsafe.Sizeof(consoleFontInfoEx{}))}
	r1, _, err := procGetCurrentConsoleFontEx.Call(uintptr(handle), uintptr(0), uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		return info, false, err
	}
	return info, true, nil
}

func setConsoleFont(handle windows.Handle, info consoleFontInfoEx) error {
	info.cbSize = uint32(unsafe.Sizeof(consoleFontInfoEx{}))
	r1, _, err := procSetCurrentConsoleFontEx.Call(uintptr(handle), uintptr(0), uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		return err
	}
	return nil
}

func fontFaceName(info consoleFontInfoEx) string {
	return windows.UTF16ToString(info.faceName[:])
}

func setFontFaceName(info *consoleFontInfoEx, face string) {
	for i := range info.faceName {
		info.faceName[i] = 0
	}
	encoded := windows.StringToUTF16(face)
	for i := 0; i < len(encoded) && i < len(info.faceName); i++ {
		info.faceName[i] = encoded[i]
	}
}
