//go:build windows

package winproc

import (
	"errors"
	"unsafe"

	"golang.org/x/sys/windows"
)

// envReadCap bounds a single ReadProcessMemory of the environment block. The
// block is normally 4-16 KB; 256 KB is a generous ceiling that also caps the
// worst case when EnvironmentSize is unreadable and we have to scan for the
// double-NUL terminator ourselves.
const envReadCap = 256 * 1024

// ErrEnvUnavailable is returned when the environment block cannot be read for a
// benign reason (protected process, WOW64 mismatch, race with exit). Callers
// treat it as "no access", not a hard failure — same best-effort contract as
// Snapshot's empty Path.
var ErrEnvUnavailable = errors.New("winproc: process environment unavailable")

// ProcessEnv reads the live environment block of another process by walking its
// PEB (Process Environment Block). This is the technique Process Explorer /
// Process Hacker use: OpenProcess -> NtQueryInformationProcess(PebBaseAddress)
// -> ReadProcessMemory the PEB, the RTL_USER_PROCESS_PARAMETERS, then the
// environment strings. Fully in-process (no PowerShell, no WMI).
//
// It returns the CURRENT block, not just the launch-time copy: SetEnvironmentVariable
// rewrites this same region, so a process that updated its own env is reflected.
//
// Access notes: needs PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ. The
// watchdog runs elevated (TUN), which covers almost every same-session process;
// protected/PPL processes and other sessions yield ACCESS_DENIED, surfaced as
// ErrEnvUnavailable so the caller renders "no access" rather than an error.
//
// A 64-bit reader can read a 32-bit (WOW64) target's 64-bit PEB directly — the
// environment strings live in the shared address space, so no separate WOW64
// path is required.
func ProcessEnv(pid uint32) (map[string]string, error) {
	if pid == 0 {
		return nil, ErrEnvUnavailable
	}
	h, err := windows.OpenProcess(
		windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_VM_READ, false, pid)
	if err != nil {
		return nil, ErrEnvUnavailable
	}
	defer windows.CloseHandle(h)

	var pbi windows.PROCESS_BASIC_INFORMATION
	var retLen uint32
	status := windows.NtQueryInformationProcess(
		h, windows.ProcessBasicInformation,
		unsafe.Pointer(&pbi), uint32(unsafe.Sizeof(pbi)), &retLen)
	if status != nil || pbi.PebBaseAddress == nil {
		return nil, ErrEnvUnavailable
	}

	var peb windows.PEB
	if err := readMem(h, uintptr(unsafe.Pointer(pbi.PebBaseAddress)),
		unsafe.Pointer(&peb), unsafe.Sizeof(peb)); err != nil {
		return nil, ErrEnvUnavailable
	}
	if peb.ProcessParameters == nil {
		return nil, ErrEnvUnavailable
	}

	var params windows.RTL_USER_PROCESS_PARAMETERS
	if err := readMem(h, uintptr(unsafe.Pointer(peb.ProcessParameters)),
		unsafe.Pointer(&params), unsafe.Sizeof(params)); err != nil {
		return nil, ErrEnvUnavailable
	}
	if params.Environment == nil {
		return nil, ErrEnvUnavailable
	}

	size := uintptr(params.EnvironmentSize)
	if size == 0 || size > envReadCap {
		size = envReadCap
	}
	buf := make([]uint16, size/2)
	if len(buf) == 0 {
		return nil, ErrEnvUnavailable
	}
	if err := readMem(h, uintptr(params.Environment),
		unsafe.Pointer(&buf[0]), uintptr(len(buf))*2); err != nil {
		return nil, ErrEnvUnavailable
	}
	env := parseEnvBlock(buf)
	if env == nil {
		return nil, ErrEnvUnavailable
	}
	return env, nil
}

// readMem is a thin wrapper that treats a short read as failure — a partial
// environment block would parse into garbage entries.
func readMem(h windows.Handle, addr uintptr, dst unsafe.Pointer, size uintptr) error {
	var read uintptr
	if err := windows.ReadProcessMemory(h, addr, (*byte)(dst), size, &read); err != nil {
		return err
	}
	if read < size {
		return ErrEnvUnavailable
	}
	return nil
}

// parseEnvBlock splits the UTF-16 environment block ("NAME=VALUE\0NAME2=VALUE2\0\0")
// into a map. It stops at the double-NUL terminator (an empty string) so a
// buffer padded past the real block does not add junk. Drive-specific entries
// like "=C:=C:\dir" (leading '=') are skipped.
func parseEnvBlock(buf []uint16) map[string]string {
	out := map[string]string{}
	start := 0
	for i := 0; i < len(buf); i++ {
		if buf[i] != 0 {
			continue
		}
		if i == start { // empty string -> end of block
			break
		}
		entry := windows.UTF16ToString(buf[start:i])
		start = i + 1
		if entry == "" || entry[0] == '=' {
			continue
		}
		eq := indexByteStr(entry, '=')
		if eq <= 0 {
			continue
		}
		out[entry[:eq]] = entry[eq+1:]
	}
	return out
}

func indexByteStr(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}
