//go:build windows

package ciscologin

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/winproc"
)

// protect encrypts text for the current Windows user (DPAPI) and returns the
// hex form PowerShell's ConvertFrom-SecureString writes: a blob over the
// UTF-16LE text, so either side reads what the other stored.
func protect(plain string) (string, error) {
	if plain == "" {
		return "", errors.New("empty secret")
	}
	u := utf16.Encode([]rune(plain))
	raw := make([]byte, len(u)*2)
	for i, c := range u {
		raw[2*i], raw[2*i+1] = byte(c), byte(c>>8)
	}
	in := windows.DataBlob{Size: uint32(len(raw)), Data: &raw[0]}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", fmt.Errorf("CryptProtectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) //nolint:errcheck
	return hex.EncodeToString(unsafe.Slice(out.Data, out.Size)), nil
}

func unprotect(text string) (string, error) {
	blob, err := hex.DecodeString(strings.TrimSpace(text))
	if err != nil || len(blob) == 0 {
		return "", errors.New("not a DPAPI hex blob")
	}
	in := windows.DataBlob{Size: uint32(len(blob)), Data: &blob[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", fmt.Errorf("CryptUnprotectData (stored by another user or machine?): %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) //nolint:errcheck
	raw := unsafe.Slice(out.Data, out.Size)
	u := make([]uint16, len(raw)/2)
	for i := range u {
		u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
	}
	return string(utf16.Decode(u)), nil
}

// decodeANSI turns vpncli output (the system ANSI code page) into a string.
func decodeANSI(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	cp := windows.GetACP()
	n, err := windows.MultiByteToWideChar(cp, 0, &b[0], int32(len(b)), nil, 0)
	if err != nil || n <= 0 {
		return string(b)
	}
	w := make([]uint16, n)
	if _, err := windows.MultiByteToWideChar(cp, 0, &b[0], int32(len(b)), &w[0], n); err != nil {
		return string(b)
	}
	return string(utf16.Decode(w))
}

func matchName(name string, names []string) bool {
	for _, n := range names {
		if strings.EqualFold(name, n) {
			return true
		}
	}
	return false
}

func runningByName(names ...string) bool {
	procs, err := winproc.SnapshotNames()
	if err != nil {
		return false
	}
	for _, p := range procs {
		if matchName(p.Name, names) {
			return true
		}
	}
	return false
}

// terminateByName ends every process with one of the image names.
func terminateByName(names ...string) int {
	procs, err := winproc.SnapshotNames()
	if err != nil {
		return 0
	}
	n := 0
	for _, p := range procs {
		if !matchName(p.Name, names) {
			continue
		}
		h, err := windows.OpenProcess(windows.PROCESS_TERMINATE, false, p.PID)
		if err != nil {
			continue
		}
		if windows.TerminateProcess(h, 1) == nil {
			n++
		}
		_ = windows.CloseHandle(h)
	}
	return n
}

func hiddenProc() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
}

func detachedProc() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW | windows.CREATE_NEW_PROCESS_GROUP}
}

// interactiveSession is false in session 0 (a service): no desktop to show a
// dialog on.
func interactiveSession() bool {
	var sid uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid); err != nil {
		return false
	}
	return sid != 0
}

func messageBox(title, text string) {
	t, err1 := windows.UTF16PtrFromString(title)
	m, err2 := windows.UTF16PtrFromString(text)
	if err1 != nil || err2 != nil {
		return
	}
	const mbIconInformation, mbSetForeground, mbTopmost = 0x40, 0x10000, 0x40000
	_, _ = windows.MessageBox(0, m, t, mbIconInformation|mbSetForeground|mbTopmost)
}

// readHidden reads one line from the console without echo.
func readHidden(prompt string) (string, error) {
	h := windows.Handle(os.Stdin.Fd())
	var mode uint32
	if err := windows.GetConsoleMode(h, &mode); err != nil {
		return "", errors.New("stdin is not a console: run this command in your own terminal")
	}
	fmt.Fprint(os.Stderr, prompt)
	_ = windows.SetConsoleMode(h, mode&^windows.ENABLE_ECHO_INPUT)
	defer windows.SetConsoleMode(h, mode) //nolint:errcheck
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	fmt.Fprintln(os.Stderr)
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// setClipboard puts text on the clipboard through clip.exe (ASCII text only).
func setClipboard(text string) error {
	cmd := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "clip.exe"))
	cmd.Stdin = strings.NewReader(text)
	cmd.SysProcAttr = hiddenProc()
	return cmd.Run()
}
