//go:build !windows

package winnet

// AdapterNetworkCategory is a stub on non-Windows so the package compiles for
// cross-platform IDE tooling and Linux CI. The product itself only ships for
// Windows.
func AdapterNetworkCategory(alias string) (NetworkCategory, error) {
	return 0, ErrUnsupported
}
