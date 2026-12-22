//go:build !windows

package winnet

// WinHTTPProxy is a stub on non-Windows; production is Windows-only.
func WinHTTPProxy() (WinHTTPProxyInfo, error) {
	return WinHTTPProxyInfo{}, ErrUnsupported
}
