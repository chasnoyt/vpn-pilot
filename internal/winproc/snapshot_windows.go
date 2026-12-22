//go:build windows

package winproc

import (
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	th32csSnapprocess              = 0x00000002
	processQueryLimitedInformation = 0x1000
)

// Snapshot enumerates all running processes via the Toolhelp32 API and tries
// to enrich each with a full image path via OpenProcess+QueryFullProcessImageName.
// Full paths require opening each process; use SnapshotNames when unneeded. Fully
// in-process — never touches WmiPrvSE.
//
// Best-effort: a failure to open any individual process leaves Path empty for
// that PID rather than aborting the entire snapshot. Same contract as the
// previous PowerShell `Get-Process` path — protected processes always returned
// empty Path there too.
func Snapshot() ([]ProcessInfo, error) {
	return snapshot(true)
}

// SnapshotNames enumerates PID, parent PID and executable name without opening
// individual processes. Path is empty; names come directly from Toolhelp32.
func SnapshotNames() ([]ProcessInfo, error) {
	return snapshot(false)
}

func snapshot(withPaths bool) ([]ProcessInfo, error) {
	snap, err := windows.CreateToolhelp32Snapshot(th32csSnapprocess, 0)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(snap)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))

	if err := windows.Process32First(snap, &entry); err != nil {
		return nil, err
	}

	var out []ProcessInfo
	for {
		name := windows.UTF16ToString(entry.ExeFile[:])
		// Strip ".exe" so callers can match against canonical process names
		// the same way `Get-Process` ProcessName does (sans extension).
		canonical := strings.TrimSuffix(strings.ToLower(name), ".exe")
		if canonical == "" {
			canonical = name
		}
		var path string
		if withPaths {
			path = imagePath(entry.ProcessID)
		}
		out = append(out, ProcessInfo{
			PID:  entry.ProcessID,
			PPID: entry.ParentProcessID,
			Name: canonical,
			Path: path,
		})
		if err := windows.Process32Next(snap, &entry); err != nil {
			if err == windows.ERROR_NO_MORE_FILES {
				break
			}
			return out, err
		}
	}
	return out, nil
}

func imagePath(pid uint32) string {
	if pid == 0 {
		return ""
	}
	h, err := windows.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)

	buf := make([]uint16, windows.MAX_PATH)
	size := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &size); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:size])
}
