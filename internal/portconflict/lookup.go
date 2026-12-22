// Package portconflict resolves "who holds this local TCP port" on demand.
// It is consumed by the activator's fast-fail classifier to enrich
// BindConflict events with the offending PID + process name, so the TUI can
// show "port 18080 held by node.exe" instead of an opaque "bind failed".
//
// The package has a Windows-native implementation (iphlpapi
// GetExtendedTcpTable) and a stub for other platforms that returns
// ErrUnsupported. Callers should treat any error other than ErrNotFound as
// "metadata enrichment failed — keep the event but show no detail" rather
// than as a fatal: the BindConflict category is still valid even if we
// can't resolve the owner.
package portconflict

import "errors"

// ErrUnsupported is returned by Lookup on non-Windows builds. Callers should
// treat it as "no metadata available" — not as a runtime error.
var ErrUnsupported = errors.New("portconflict: not supported on this platform")

// ErrNotFound is returned when no listener is bound to the requested port.
// Distinct from ErrUnsupported so callers can tell "we looked and nobody is
// there" (typical race: the port freed itself between FATAL and the lookup)
// from "we don't have the OS API to look".
var ErrNotFound = errors.New("portconflict: no listener on port")

// Listener is the slim subset of information about the process holding a TCP
// port. ProcessName follows the canonical `winproc.ProcessInfo.Name` shape
// (lower-case, ".exe" suffix stripped) so consumers can string-match the same
// way they do against the existing process snapshot.
//
// Path is best-effort: protected processes return ACCESS_DENIED to
// OpenProcess and Path stays empty even when PID and ProcessName resolve.
type Listener struct {
	PID         int
	ProcessName string
	Path        string
}
