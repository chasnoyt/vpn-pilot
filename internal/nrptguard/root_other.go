//go:build !windows

package nrptguard

import (
	"singbox-watchdog/internal/regwatch"
)

// nrptRegistryRoot on non-Windows returns the zero hive. The value is
// never dereferenced because regwatch.Native() on non-Windows always
// returns a stub whose Watch errors before touching Spec.Root — so
// WatchRuntime takes the pollLoop fallback path immediately.
func nrptRegistryRoot() regwatch.RegistryKey {
	return 0
}
