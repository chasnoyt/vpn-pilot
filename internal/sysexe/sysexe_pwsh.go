package sysexe

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// pwshCandidate is one discovered pwsh.exe with its parsed version, used to
// pick the newest stable install when several are registered. Pure data so the
// selection logic is unit-testable off-Windows.
type pwshCandidate struct {
	path    string
	major   int
	minor   int
	patch   int
	preview bool
}

// parsePwshVersion parses a PowerShellCore SemanticVersion string ("7.4.6",
// "7.5.0-preview.3") into comparable parts. Missing/garbage parses to zeros,
// which simply sorts lowest. A "-"/"+" suffix marks a pre-release.
func parsePwshVersion(s string) (major, minor, patch int, preview bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, 0, false
	}
	preview = strings.ContainsAny(s, "-+")
	core := s
	if i := strings.IndexAny(core, "-+"); i >= 0 {
		core = core[:i]
	}
	parts := strings.Split(core, ".")
	at := func(i int) int {
		if i < len(parts) {
			n, _ := strconv.Atoi(strings.TrimSpace(parts[i]))
			return n
		}
		return 0
	}
	return at(0), at(1), at(2), preview
}

// pwshLess reports whether a is the weaker candidate (b should win): higher
// (major, minor, patch) wins; on an exact version tie a stable build beats a
// pre-release.
func pwshLess(a, b pwshCandidate) bool {
	switch {
	case a.major != b.major:
		return a.major < b.major
	case a.minor != b.minor:
		return a.minor < b.minor
	case a.patch != b.patch:
		return a.patch < b.patch
	case a.preview != b.preview:
		return a.preview && !b.preview
	default:
		return false
	}
}

// pickHighestPwsh returns the newest stable candidate, or "" if none.
func pickHighestPwsh(cands []pwshCandidate) string {
	if len(cands) == 0 {
		return ""
	}
	best := cands[0]
	for _, c := range cands[1:] {
		if pwshLess(best, c) {
			best = c
		}
	}
	return best.path
}

// pwshFromFixedPaths is the last-resort tier: the well-known MSI install
// locations under %ProgramFiles% (admin-only-writable, so trusted). Used only
// when neither HKLM InstalledVersions nor App Paths registered a usable path.
func pwshFromFixedPaths() string {
	var roots []string
	if pf := os.Getenv("ProgramFiles"); pf != "" {
		roots = append(roots, pf)
	}
	roots = append(roots, `C:\Program Files`)
	if pf := os.Getenv("ProgramFiles(x86)"); pf != "" {
		roots = append(roots, pf)
	}
	for _, r := range roots {
		for _, sub := range []string{"7", "7-preview"} {
			exe := filepath.Join(r, "PowerShell", sub, "pwsh.exe")
			if isFile(exe) {
				return exe
			}
		}
	}
	return ""
}
