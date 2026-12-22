//go:build !windows

package winnet

// NetConnectionNameExists is Windows-only.
func NetConnectionNameExists(string) (bool, error) {
	return false, ErrUnsupported
}
