//go:build !windows

package process

// configureAdapterWatch on non-Windows is a no-op. The product itself only
// ships for Windows; this stub keeps `go vet` / IDE tooling green on Linux
// CI without dragging the iphlpapi callback wiring into a build that has no
// kernel-event source to talk to.
//
// The package-level defaultAdapterSource (initialised to the polling source
// in adapter_watcher.go) stays in place — its behaviour matches the
// pre-B81 watchAdapterWith loop bit-for-bit.
func configureAdapterWatch(mode string, logFn func(level, msg string)) error {
	_, _ = mode, logFn
	return nil
}
