//go:build windows

package proxyhealth

import (
	"unsafe"

	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/portconflict"
)

const (
	th32csSnapProcess              = 0x00000002
	processQueryLimitedInformation = 0x1000
)

var (
	modkernel32               = windows.NewLazySystemDLL("kernel32.dll")
	procGetProcessHandleCount = modkernel32.NewProc("GetProcessHandleCount")
)

// nativeResolvePort finds the PID listening on port via portconflict (iphlpapi
// GetExtendedTcpTable). ok=false when nobody listens (client down) or the
// lookup API is unavailable.
func nativeResolvePort(port int) (uint32, bool) {
	l, err := portconflict.Lookup(port)
	if err != nil || l.PID <= 0 {
		return 0, false
	}
	return uint32(l.PID), true
}

// nativeSample reads the process's thread count (Toolhelp32 snapshot) and
// handle count (GetProcessHandleCount). ok=false if the process is gone. A
// partial read (thread count found but handle count denied on a protected
// process) still returns ok=true with Handles=0, so a thread leak alerts even
// when the handle count cannot be read.
func nativeSample(pid uint32) (Sample, bool) {
	if pid == 0 {
		return Sample{}, false
	}
	threads, found := threadCount(pid)
	if !found {
		return Sample{}, false // process no longer present
	}
	return Sample{PID: pid, Handles: handleCount(pid), Threads: threads}, true
}

// threadCount returns the cntThreads field of the process's Toolhelp32 entry.
// found=false means no process with that PID is in the snapshot (it exited).
func threadCount(pid uint32) (uint32, bool) {
	snap, err := windows.CreateToolhelp32Snapshot(th32csSnapProcess, 0)
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(snap)

	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	if err := windows.Process32First(snap, &e); err != nil {
		return 0, false
	}
	for {
		if e.ProcessID == pid {
			return e.Threads, true
		}
		if err := windows.Process32Next(snap, &e); err != nil {
			return 0, false // ERROR_NO_MORE_FILES included: pid not present
		}
	}
}

// handleCount returns the process's open handle count, or 0 when it cannot be
// read (protected process / access denied) — a best-effort metric.
func handleCount(pid uint32) uint32 {
	h, err := windows.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return 0
	}
	defer windows.CloseHandle(h)
	var count uint32
	r, _, _ := procGetProcessHandleCount.Call(uintptr(h), uintptr(unsafe.Pointer(&count)))
	if r == 0 {
		return 0
	}
	return count
}
