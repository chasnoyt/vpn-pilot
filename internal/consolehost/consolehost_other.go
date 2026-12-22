//go:build !windows

package consolehost

// Detect has no console host to inspect outside Windows.
func Detect() Kind { return Unknown }

// MissingGlyphs cannot ask a font outside Windows.
func MissingGlyphs(face, s string) ([]rune, bool) { return nil, false }
