//go:build !windows

package admin

// IsElevated is a non-Windows stub so tests and IDE tooling can load the
// package. The product itself is Windows-only.
func IsElevated() (bool, error) {
	return true, nil
}
