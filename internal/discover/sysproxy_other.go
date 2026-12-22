//go:build !windows

package discover

// readWinINETRegistry / readMachineEnvProxyRegistry are stubs on non-Windows.
// SystemProxy() degrades to env-vars-only on this platform, matching the
// cross-platform IDE-tooling expectation: the product runs only on Windows.

func readWinINETRegistry(_ string) (WinINETProxy, error) {
	return WinINETProxy{}, unsupportedHive("non-windows")
}

func readMachineEnvProxyRegistry() (EnvProxy, error) {
	return EnvProxy{}, nil
}
