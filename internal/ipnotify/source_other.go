//go:build !windows

package ipnotify

// newEventSource on non-Windows always reports ErrNotSupported. The product
// itself only ships for Windows; this stub exists so the package compiles
// under Linux CI and IDE tooling.
//
// New("auto", ...) catches the error and falls through to the polling source,
// keeping behaviour symmetric with a Windows host on which iphlpapi rejects
// the registration (hardened SKU / Server Core).
func newEventSource(log LogFunc) (Source, error) {
	if log != nil {
		log("debug", "ipnotify: non-Windows build — event source unavailable")
	}
	return nil, ErrNotSupported
}
