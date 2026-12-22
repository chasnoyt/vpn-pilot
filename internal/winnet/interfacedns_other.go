//go:build !windows

package winnet

// InterfaceDNSServers is Windows-only.
func InterfaceDNSServers(string) ([]string, error) {
	return nil, ErrUnsupported
}
