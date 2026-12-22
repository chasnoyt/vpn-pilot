//go:build !windows

package winproc

import "time"

// ProcessCPUTime is a stub on non-Windows; production is Windows-only.
func ProcessCPUTime(pid uint32) (time.Duration, error) {
	return 0, ErrUnsupported
}
