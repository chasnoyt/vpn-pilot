//go:build !windows

package winnet

// IPForwardTable / IPInterfaceTable / SetIPInterfaceMetric are stubs on
// non-Windows; production is Windows-only.
func IPForwardTable() ([]Route, error) {
	return nil, ErrUnsupported
}

func IPInterfaceTable() ([]IPInterface, error) {
	return nil, ErrUnsupported
}

func SetIPInterfaceMetric(family uint16, ifIndex uint32, metric uint32, useAutomatic bool) error {
	return ErrUnsupported
}
