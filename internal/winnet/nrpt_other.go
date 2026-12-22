//go:build !windows

package winnet

// NRPTRules is a stub on non-Windows; production is Windows-only.
func NRPTRules() ([]NRPTRule, error) {
	return nil, ErrUnsupported
}
