package discover

import (
	"context"
	"fmt"
	"os"
	"time"

	"singbox-watchdog/internal/winnet"
)

// WinHTTPProxy holds the machine-wide WinHTTP proxy reported by
// winhttp!WinHttpGetDefaultProxyConfiguration. Direct == true means "no proxy".
// WinHTTP is the HTTP API used by services like BITS, Windows Update,
// autodiscover, and many .NET system components — distinct from WinINET.
type WinHTTPProxy struct {
	Direct     bool
	Server     string
	BypassList []string
}

// WinINETProxy holds the WinINET proxy from `HKCU|HKLM\Software\Microsoft\
// Windows\CurrentVersion\Internet Settings`. WinINET is the per-user HTTP API
// read by Edge, IE, Chrome (by default), and a large set of .NET apps. A
// non-zero ProxyEnable that does not point at our local SOCKS port is the
// most common silent traffic leak past sing-box's TUN.
type WinINETProxy struct {
	Enable        bool
	Server        string
	Override      string
	AutoConfigURL string
}

// EnvProxy holds the HTTP_PROXY / HTTPS_PROXY / NO_PROXY environment variables
// (CLI tools — curl, python, go modules — read these instead of WinINET).
// Values returned by SystemProxy() include both process-inherited values and
// machine-scope values resolved via the registry.
type EnvProxy struct {
	HTTPProxy  string
	HTTPSProxy string
	NoProxy    string
}

// SystemProxyInfo aggregates Windows proxy settings across the four layers
// where applications actually read them. Best-effort: per-layer failures are
// appended to Errors so partial data is always preferred over none.
type SystemProxyInfo struct {
	WinHTTP        WinHTTPProxy
	WinINETUser    WinINETProxy
	WinINETMachine WinINETProxy
	EnvProxy       EnvProxy
	At             time.Time
	Errors         []string
}

// HasAny reports whether any proxy layer is configured. Useful as a hint for
// the UI: when false, the panel can stay collapsed.
func (s SystemProxyInfo) HasAny() bool {
	return !s.WinHTTP.Direct ||
		s.WinINETUser.Enable ||
		s.WinINETMachine.Enable ||
		s.EnvProxy.HTTPProxy != "" ||
		s.EnvProxy.HTTPSProxy != ""
}

// Test seams. Production wires native (winhttp + registry); tests substitute
// closures so aggregator logic can be exercised without a real Windows env.
var (
	winhttpFn         = nativeWinHTTP
	winINETFn         = nativeWinINET
	machineEnvProxyFn = nativeMachineEnvProxy
)

// SystemProxy returns a four-layer snapshot of Windows proxy settings.
// Bounded timeout (4s) — caller treats per-layer failure as "unknown".
func SystemProxy() SystemProxyInfo {
	return SystemProxyContext(context.Background())
}

// SystemProxyContext is the ctx-aware variant of SystemProxy.
func SystemProxyContext(parent context.Context) SystemProxyInfo {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	info := SystemProxyInfo{At: time.Now()}
	if winhttp, err := winhttpFn(ctx); err == nil {
		info.WinHTTP = winhttp
	} else {
		info.Errors = append(info.Errors, "winhttp: "+err.Error())
		info.WinHTTP.Direct = true
	}
	if user, err := winINETFn(ctx, winINETHKCU); err == nil {
		info.WinINETUser = user
	} else {
		info.Errors = append(info.Errors, "wininet user: "+err.Error())
	}
	if mach, err := winINETFn(ctx, winINETHKLM); err == nil {
		info.WinINETMachine = mach
	} else {
		info.Errors = append(info.Errors, "wininet machine: "+err.Error())
	}
	info.EnvProxy = currentEnvProxy()
	if mach, err := machineEnvProxyFn(ctx); err == nil {
		if info.EnvProxy.HTTPProxy == "" {
			info.EnvProxy.HTTPProxy = mach.HTTPProxy
		}
		if info.EnvProxy.HTTPSProxy == "" {
			info.EnvProxy.HTTPSProxy = mach.HTTPSProxy
		}
		if info.EnvProxy.NoProxy == "" {
			info.EnvProxy.NoProxy = mach.NoProxy
		}
	} else {
		info.Errors = append(info.Errors, "env machine: "+err.Error())
	}
	return info
}

const (
	winINETHKCU = "HKCU"
	winINETHKLM = "HKLM"
)

func currentEnvProxy() EnvProxy {
	return EnvProxy{
		HTTPProxy:  firstNonEmptyEnv("HTTP_PROXY", "http_proxy"),
		HTTPSProxy: firstNonEmptyEnv("HTTPS_PROXY", "https_proxy"),
		NoProxy:    firstNonEmptyEnv("NO_PROXY", "no_proxy"),
	}
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := os.Getenv(k); v != "" {
			return v
		}
	}
	return ""
}

// nativeWinHTTP wraps winnet.WinHTTPProxy into the discover-side shape so the
// public type stays decoupled from internal/winnet.
func nativeWinHTTP(_ context.Context) (WinHTTPProxy, error) {
	info, err := winnet.WinHTTPProxy()
	if err != nil {
		return WinHTTPProxy{}, err
	}
	return WinHTTPProxy{
		Direct:     info.Direct,
		Server:     info.Server,
		BypassList: append([]string(nil), info.BypassList...),
	}, nil
}

func nativeWinINET(_ context.Context, hive string) (WinINETProxy, error) {
	return readWinINETRegistry(hive)
}

func nativeMachineEnvProxy(_ context.Context) (EnvProxy, error) {
	return readMachineEnvProxyRegistry()
}

func unsupportedHive(hive string) error {
	return fmt.Errorf("sysproxy: unknown hive %q", hive)
}
