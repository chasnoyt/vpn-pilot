//go:build !windows

package winnet

// FlushDNSCache is Windows-only.
func FlushDNSCache() error { return ErrUnsupported }
