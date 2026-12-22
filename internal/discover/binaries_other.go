//go:build !windows

package discover

// enumerateRegistryBinaries is a stub on non-Windows; production is Windows-only.
func enumerateRegistryBinaries(_ []string) ([]registryBinaryRow, error) {
	return nil, nil
}
