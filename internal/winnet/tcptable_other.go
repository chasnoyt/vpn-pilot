//go:build !windows

package winnet

// TCPTable is a stub on non-Windows; production is Windows-only.
func TCPTable(class TCPTableClass) ([]TCPRow, error) {
	return nil, ErrUnsupported
}
