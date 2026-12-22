package winnet

// WinHTTPProxyInfo mirrors the slim subset of WINHTTP_PROXY_INFO the watchdog
// reads. Direct == true means "no proxy / direct access" — applications using
// WinHTTP (BITS, .NET system components, autodiscover) bypass the proxy
// entirely. A non-direct configuration with empty Server is treated as Direct.
type WinHTTPProxyInfo struct {
	Direct     bool
	Server     string
	BypassList []string
}
