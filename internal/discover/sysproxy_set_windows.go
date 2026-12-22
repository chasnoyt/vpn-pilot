//go:build windows

package discover

import (
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// SetWinINETUserProxy enables the per-user (HKCU) WinINET proxy and points
// ProxyServer at server (a "host:port" string), then signals running WinINET
// hosts to re-read. HKCU is user-writable, so no elevation is required and the
// change is fully reversible via DisableWinINETUserProxy.
//
// This mutates ONLY the user layer. WinHTTP (machine) and the HKLM environment
// are intentionally left untouched in this version — those need elevation and a
// wider blast radius the System proxy tab does not take on yet.
func SetWinINETUserProxy(server string) error {
	if server == "" {
		return fmt.Errorf("sysproxy: empty proxy server")
	}
	k, err := registry.OpenKey(registry.CURRENT_USER, winINETKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open HKCU\\%s for write: %w", winINETKeyPath, err)
	}
	defer k.Close()
	if err := k.SetStringValue("ProxyServer", server); err != nil {
		return fmt.Errorf("set ProxyServer: %w", err)
	}
	if err := k.SetDWordValue("ProxyEnable", 1); err != nil {
		return fmt.Errorf("set ProxyEnable: %w", err)
	}
	notifyWinINETSettingsChanged()
	return nil
}

// DisableWinINETUserProxy turns the per-user (HKCU) WinINET proxy off
// (ProxyEnable=0) and notifies running WinINET hosts. ProxyServer is left in
// place so the previous target is one keystroke away from being re-enabled.
func DisableWinINETUserProxy() error {
	k, err := registry.OpenKey(registry.CURRENT_USER, winINETKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open HKCU\\%s for write: %w", winINETKeyPath, err)
	}
	defer k.Close()
	if err := k.SetDWordValue("ProxyEnable", 0); err != nil {
		return fmt.Errorf("set ProxyEnable: %w", err)
	}
	notifyWinINETSettingsChanged()
	return nil
}

// WinINET re-reads its registry-backed settings only after an explicit
// InternetSetOption notification; without it, already-running browsers keep a
// stale in-memory copy until restart. These two option codes match what
// `netsh winhttp ...` and the Internet Options UI emit (mirrors the seam in
// internal/proxyguard/guard_windows.go).
const (
	sysproxyInternetOptionSettingsChanged = 39
	sysproxyInternetOptionRefresh         = 37
)

var (
	sysproxyWininetDLL      = windows.NewLazySystemDLL("wininet.dll")
	sysproxyInternetSetOpt = sysproxyWininetDLL.NewProc("InternetSetOptionW")
)

func notifyWinINETSettingsChanged() {
	sysproxyInternetSetOpt.Call(0, uintptr(sysproxyInternetOptionSettingsChanged), 0, 0)
	sysproxyInternetSetOpt.Call(0, uintptr(sysproxyInternetOptionRefresh), 0, 0)
}
