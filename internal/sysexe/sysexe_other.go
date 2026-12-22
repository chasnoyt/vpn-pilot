//go:build !windows

package sysexe

// pwsh7Path is Windows-only; there is no PowerShell 7 to resolve on other
// platforms (the package is built non-Windows only for vet/IDE), so callers
// fall back to the canonical / bare name as before. Declared as a var to match
// the Windows build and let tests stub it.
var pwsh7Path = func() string { return "" }
