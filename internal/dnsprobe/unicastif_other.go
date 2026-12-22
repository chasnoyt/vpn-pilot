//go:build !windows

package dnsprobe

// setUnicastIF is a no-op stub so the package builds under `go vet` / IDEs on
// non-Windows hosts. vpn-pilot is Windows-only at runtime; a probe that silently
// ignored the pin would be worse than one that does not compile, so if this ever
// needs a real implementation (SO_BINDTODEVICE / IP_BOUND_IF), write it rather
// than letting the caller believe the interface was pinned.
func setUnicastIF(fd uintptr, ifIndex uint32) error {
	return nil
}
