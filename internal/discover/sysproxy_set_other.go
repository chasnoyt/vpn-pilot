//go:build !windows

package discover

import "errors"

// errSysProxyWindowsOnly is returned by the WinINET proxy mutators on
// non-Windows builds. The System proxy tab only exposes these actions on
// Windows, but the package must still compile cross-platform for tests.
var errSysProxyWindowsOnly = errors.New("sysproxy: WinINET proxy control is Windows-only")

// SetWinINETUserProxy is a no-op stub on non-Windows builds.
func SetWinINETUserProxy(string) error { return errSysProxyWindowsOnly }

// DisableWinINETUserProxy is a no-op stub on non-Windows builds.
func DisableWinINETUserProxy() error { return errSysProxyWindowsOnly }
