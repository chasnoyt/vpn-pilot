package winnet

import "errors"

// ErrUnsupported is returned by every winnet primitive on non-Windows builds.
// Callers in internal/discover treat it the same as a Windows API failure:
// "no enrichment available", continue with whatever else they have.
var ErrUnsupported = errors.New("winnet: not supported on this platform")
