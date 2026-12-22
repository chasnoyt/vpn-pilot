//go:build !windows

package winproc

import "errors"

// ErrEnvUnavailable mirrors the Windows definition so cross-platform callers can
// reference it. On non-Windows builds ProcessEnv is always unsupported.
var ErrEnvUnavailable = errors.New("winproc: process environment unavailable")

// ProcessEnv is a stub on non-Windows; production is Windows-only.
func ProcessEnv(pid uint32) (map[string]string, error) {
	return nil, ErrUnsupported
}
