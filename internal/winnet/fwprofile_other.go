//go:build !windows

package winnet

// FirewallProfiles is a stub on non-Windows so the package compiles for
// cross-platform IDE tooling and Linux CI. The product itself only ships for
// Windows.
func FirewallProfiles() (map[NetworkCategory]FirewallProfile, error) {
	return nil, ErrUnsupported
}
