//go:build !windows

package portconflict

// Lookup is a non-Windows stub: the watchdog only ships on Windows, but
// keeping a compilable non-Windows path keeps `go build` / `go test` from
// failing on Linux CI nodes that compile the whole module.
func Lookup(port int) (Listener, error) {
	return Listener{}, ErrUnsupported
}
