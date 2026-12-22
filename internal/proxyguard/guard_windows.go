//go:build windows

package proxyguard

import (
	"fmt"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// HKCU path the WinINET proxy fields live on. Matches the registry
// surface read by internal/discover/sysproxy_windows.go.
//
// Kept as a local alias of the shared winINETRegPath (declared in
// guard.go) so the Open* helpers below stay readable. Both must stay
// in sync.
const winINETKeyPath = winINETRegPath

// winINETRegRoot is the registry hive the WatchRuntime regwatch.Spec
// targets on Windows. Declared per-platform so guard.go (which builds
// the Spec) never has to import golang.org/x/sys/windows/registry —
// that package is Windows-only and would break non-Windows compilation
// of the guard struct.
var winINETRegRoot = registry.CURRENT_USER

// nativeProxyState reads ProxyEnable + ProxyServer from HKCU. Missing key
// is not an error: a fresh user hive has no Internet Settings subkey at
// all (zero-value proxyState, Enable=false).
func nativeProxyState() (proxyState, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, winINETKeyPath, registry.QUERY_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return proxyState{}, nil
		}
		return proxyState{}, err
	}
	defer k.Close()
	out := proxyState{}
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		out.Enable = v != 0
	}
	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		out.Server = v
	}
	return out, nil
}

// nativeReadOverride returns the current ProxyOverride raw string ("" if
// the value does not exist).
func nativeReadOverride() (string, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, winINETKeyPath, registry.QUERY_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return "", nil
		}
		return "", err
	}
	defer k.Close()
	v, _, err := k.GetStringValue("ProxyOverride")
	if err != nil {
		if err == registry.ErrNotExist {
			return "", nil
		}
		return "", err
	}
	return v, nil
}

// nativeWriteOverride writes the merged ProxyOverride value back to HKCU.
// We use OpenKey (not CreateKey) so a missing Internet Settings key
// surfaces as an error rather than silently creating it — every Windows
// install has this key from first boot and an absent one is a sign that
// something else is wrong.
func nativeWriteOverride(value string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, winINETKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open HKCU\\%s for write: %w", winINETKeyPath, err)
	}
	defer k.Close()
	return k.SetStringValue("ProxyOverride", value)
}

// nativeWriteProxyServer repoints the system proxy at value. Only the address
// is rewritten: ProxyEnable is left exactly as found, because whether the user
// wants a system proxy at all is their decision — this only decides where it
// points when they (or an underlay GUI) have one turned on.
func nativeWriteProxyServer(value string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, winINETKeyPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("open HKCU\\%s for write: %w", winINETKeyPath, err)
	}
	defer k.Close()
	return k.SetStringValue("ProxyServer", value)
}

// WinINET re-reads its registry-backed settings only after an explicit
// InternetSetOption notification. Without it, browsers already running
// will keep their stale in-memory copy until restart. The two options
// below match what `netsh winhttp ...` and the Internet Options UI emit.
const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

var (
	wininetDLL             = windows.NewLazySystemDLL("wininet.dll")
	procInternetSetOptionW = wininetDLL.NewProc("InternetSetOptionW")
)

// nativeNotifyInternetSettingsChanged signals running WinINET hosts to
// re-read their proxy settings. Errors are swallowed: notification is
// best-effort, the registry write already succeeded.
func nativeNotifyInternetSettingsChanged() {
	procInternetSetOptionW.Call(0, uintptr(internetOptionSettingsChanged), 0, 0)
	procInternetSetOptionW.Call(0, uintptr(internetOptionRefresh), 0, 0)
}
