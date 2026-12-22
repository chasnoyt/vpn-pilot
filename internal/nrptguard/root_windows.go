//go:build windows

package nrptguard

import (
	"golang.org/x/sys/windows/registry"

	"singbox-watchdog/internal/regwatch"
)

// nrptRegistryRoot returns the registry hive for the NRPT key. On
// Windows this is HKEY_LOCAL_MACHINE; the underlying type
// `regwatch.RegistryKey` is `registry.Key` on Windows so the cast is
// the identity.
//
// The split into root_windows.go / root_other.go is necessary because
// `golang.org/x/sys/windows/registry` is not importable on non-Windows
// builds — regwatch already pays this price via its own
// source_windows.go / source_other.go split; nrptguard mirrors that
// pattern locally so guard.go itself stays cross-platform.
func nrptRegistryRoot() regwatch.RegistryKey {
	return registry.LOCAL_MACHINE
}
