// Package winproc wraps the Toolhelp32 process snapshot and the SCM service
// enumeration so the watchdog hot path does not have to spawn `Get-Process`
// or `Get-Service` (both go through WmiPrvSE-backed CIM providers).
package winproc

import "errors"

// ErrUnsupported is returned by every winproc primitive on non-Windows builds.
var ErrUnsupported = errors.New("winproc: not supported on this platform")
