//go:build !windows

package winnet

// AdaptersAddresses is a stub on non-Windows; production is Windows-only.
func AdaptersAddresses() ([]AdapterAddress, error) {
	return nil, ErrUnsupported
}
