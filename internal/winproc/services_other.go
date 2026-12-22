//go:build !windows

package winproc

// Services is a stub on non-Windows; production is Windows-only.
func Services() ([]ServiceInfo, error) {
	return nil, ErrUnsupported
}
