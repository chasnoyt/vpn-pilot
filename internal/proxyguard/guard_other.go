//go:build !windows

package proxyguard

import (
	"errors"

	"singbox-watchdog/internal/regwatch"
)

// errUnsupported keeps the non-windows shape compilable for tooling that
// still tries to vet other platforms (CI matrix, go.dev). Production
// always runs on windows.
var errUnsupported = errors.New("proxyguard: WinINET registry only available on windows")

// winINETRegRoot on non-Windows is a zero-valued placeholder. The
// regwatch.Native() source on non-Windows always returns FellBack(true)
// before touching this field, so the value is never inspected at
// runtime. Declared here so guard.go (shared across platforms) can
// reference it unconditionally when building the WatchRuntime Spec.
var winINETRegRoot regwatch.RegistryKey

func nativeProxyState() (proxyState, error) { return proxyState{}, errUnsupported }
func nativeReadOverride() (string, error)   { return "", errUnsupported }
func nativeWriteOverride(string) error      { return errUnsupported }
func nativeWriteProxyServer(string) error   { return errUnsupported }
func nativeNotifyInternetSettingsChanged()  {}
