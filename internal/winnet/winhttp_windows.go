//go:build windows

package winnet

import (
	"fmt"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	winhttpDLL                              = windows.NewLazySystemDLL("winhttp.dll")
	procWinHttpGetDefaultProxyConfiguration = winhttpDLL.NewProc("WinHttpGetDefaultProxyConfiguration")

	kernel32       = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalFree = kernel32.NewProc("GlobalFree")
)

func globalFree(p uintptr) {
	if p == 0 {
		return
	}
	procGlobalFree.Call(p)
}

const (
	winhttpAccessTypeNamedProxy = 3 // WINHTTP_ACCESS_TYPE_NAMED_PROXY
)

// winhttpProxyInfo mirrors WINHTTP_PROXY_INFO. Sizeof on amd64 = 24 bytes:
// 4 (DwAccessType) + 4 padding + 8 (LpszProxy) + 8 (LpszProxyBypass).
type winhttpProxyInfo struct {
	DwAccessType    uint32
	LpszProxy       *uint16
	LpszProxyBypass *uint16
}

// WinHTTPProxy returns the machine-wide default WinHTTP proxy configuration.
// Per-call cost ~50 µs; never spawns netsh, never goes through WmiPrvSE.
//
// String fields LpszProxy / LpszProxyBypass are allocated by WinHTTP; we
// release them via GlobalFree right after copying their contents into Go.
func WinHTTPProxy() (WinHTTPProxyInfo, error) {
	var info winhttpProxyInfo
	r1, _, errno := procWinHttpGetDefaultProxyConfiguration.Call(uintptr(unsafe.Pointer(&info)))
	if r1 == 0 {
		if errno != nil && errno != syscall.Errno(0) {
			return WinHTTPProxyInfo{}, errno
		}
		return WinHTTPProxyInfo{}, fmt.Errorf("WinHttpGetDefaultProxyConfiguration failed")
	}

	out := WinHTTPProxyInfo{}
	if info.LpszProxy != nil {
		out.Server = windows.UTF16PtrToString(info.LpszProxy)
		globalFree(uintptr(unsafe.Pointer(info.LpszProxy)))
	}
	if info.LpszProxyBypass != nil {
		raw := windows.UTF16PtrToString(info.LpszProxyBypass)
		globalFree(uintptr(unsafe.Pointer(info.LpszProxyBypass)))
		out.BypassList = splitProxyBypass(raw)
	}
	out.Direct = info.DwAccessType != winhttpAccessTypeNamedProxy || strings.TrimSpace(out.Server) == ""
	return out, nil
}

// splitProxyBypass parses the WinHTTP bypass-list format. Per MSDN, entries
// are separated by semicolons or whitespace; "<local>" is a sentinel matching
// any local hostname.
func splitProxyBypass(raw string) []string {
	if raw == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ';', ' ', '\t', '\n', '\r':
			return true
		}
		return false
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f != "" {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
