//go:build windows

package winproc

import (
	"time"

	"golang.org/x/sys/windows"
)

// ProcessCPUTime returns the total CPU time (kernel + user) pid has consumed
// since it started. OpenProcess with QUERY_LIMITED_INFORMATION works across
// integrity levels (the watchdog runs elevated anyway, but the limited right
// keeps this callable from tooling too). One syscall pair per call — cheap
// enough for a periodic sampler, never touches WmiPrvSE.
func ProcessCPUTime(pid uint32) (time.Duration, error) {
	h, err := windows.OpenProcess(processQueryLimitedInformation, false, pid)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(h)
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &creation, &exit, &kernel, &user); err != nil {
		return 0, err
	}
	return filetimeDuration(kernel) + filetimeDuration(user), nil
}

// filetimeDuration converts a FILETIME tick count (100ns units) into a
// time.Duration. GetProcessTimes reports kernel/user as durations, not
// timestamps, so no epoch adjustment applies.
func filetimeDuration(ft windows.Filetime) time.Duration {
	ticks := (uint64(ft.HighDateTime) << 32) | uint64(ft.LowDateTime)
	return time.Duration(ticks * 100)
}
