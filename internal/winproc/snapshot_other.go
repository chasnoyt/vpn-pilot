//go:build !windows

package winproc

// Snapshot is a stub on non-Windows; production is Windows-only.
func Snapshot() ([]ProcessInfo, error) {
	return nil, ErrUnsupported
}

// SnapshotNames is a stub on non-Windows; production is Windows-only.
func SnapshotNames() ([]ProcessInfo, error) {
	return nil, ErrUnsupported
}
