//go:build windows

package discover

import (
	"golang.org/x/sys/windows/registry"
)

const winINETKeyPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

const machineEnvKeyPath = `System\CurrentControlSet\Control\Session Manager\Environment`

// readWinINETRegistry reads ProxyEnable + ProxyServer + ProxyOverride +
// AutoConfigURL from the chosen Internet Settings hive. Per-call cost ~20 µs;
// missing key is treated as "no proxy" (zero-value WinINETProxy, no error).
func readWinINETRegistry(hive string) (WinINETProxy, error) {
	var rootKey registry.Key
	switch hive {
	case winINETHKCU:
		rootKey = registry.CURRENT_USER
	case winINETHKLM:
		rootKey = registry.LOCAL_MACHINE
	default:
		return WinINETProxy{}, unsupportedHive(hive)
	}
	k, err := registry.OpenKey(rootKey, winINETKeyPath, registry.QUERY_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return WinINETProxy{}, nil
		}
		return WinINETProxy{}, err
	}
	defer k.Close()

	out := WinINETProxy{}
	if v, _, err := k.GetIntegerValue("ProxyEnable"); err == nil {
		out.Enable = v != 0
	}
	if v, _, err := k.GetStringValue("ProxyServer"); err == nil {
		out.Server = v
	}
	if v, _, err := k.GetStringValue("ProxyOverride"); err == nil {
		out.Override = v
	}
	if v, _, err := k.GetStringValue("AutoConfigURL"); err == nil {
		out.AutoConfigURL = v
	}
	return out, nil
}

// readMachineEnvProxyRegistry reads HTTP_PROXY / HTTPS_PROXY / NO_PROXY from
// the system environment registry. Both upper- and lower-case names are
// checked because some installers set the lowercase variant only.
func readMachineEnvProxyRegistry() (EnvProxy, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, machineEnvKeyPath, registry.QUERY_VALUE)
	if err != nil {
		if err == registry.ErrNotExist {
			return EnvProxy{}, nil
		}
		return EnvProxy{}, err
	}
	defer k.Close()

	out := EnvProxy{
		HTTPProxy:  firstStringValue(k, "HTTP_PROXY", "http_proxy"),
		HTTPSProxy: firstStringValue(k, "HTTPS_PROXY", "https_proxy"),
		NoProxy:    firstStringValue(k, "NO_PROXY", "no_proxy"),
	}
	return out, nil
}

func firstStringValue(k registry.Key, names ...string) string {
	for _, n := range names {
		if v, _, err := k.GetStringValue(n); err == nil && v != "" {
			return v
		}
	}
	return ""
}
