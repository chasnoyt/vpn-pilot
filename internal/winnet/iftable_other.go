//go:build !windows

package winnet

// IfTable2 is a stub on non-Windows so the package compiles for cross-platform
// IDE tooling and Linux CI. The product itself only ships for Windows.
func IfTable2() ([]IfRow2, error) {
	return nil, ErrUnsupported
}
