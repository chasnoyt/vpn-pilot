//go:build windows

package sysexe

import (
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// pwsh7Path resolves PowerShell 7's pwsh.exe from machine-wide, admin-only-
// writable provenance, in priority order (see resolvePwsh7). HKLM\SOFTWARE and
// %ProgramFiles% are writable only by administrators, so a path discovered
// there is as trustworthy as System32 — this keeps the B69b property intact
// while preferring pwsh.
//
// Per-user installs (HKCU, %LOCALAPPDATA%\Microsoft\WindowsApps\pwsh.exe) and
// PATH are intentionally NOT consulted: an elevated process must never run a
// binary from a user-writable location. Returns "" when no trusted pwsh
// exists, so the caller falls back to Windows PowerShell 5.1.
//
// Declared as a var so tests can stub it without touching the real registry.
var pwsh7Path = resolvePwsh7

func resolvePwsh7() string {
	// 1. MSI registration with versions — newest stable wins.
	if p := pwshFromInstalledVersions(); p != "" {
		return p
	}
	// 2. App Paths registration (also MSI-written, admin-only).
	if p := pwshFromAppPaths(); p != "" {
		return p
	}
	// 3. Well-known MSI install dirs under %ProgramFiles%.
	return pwshFromFixedPaths()
}

// pwshFromInstalledVersions reads HKLM\SOFTWARE\Microsoft\PowerShellCore\
// InstalledVersions\<guid>: InstallLocation + SemanticVersion. Each existing
// pwsh.exe becomes a candidate; the newest stable is chosen.
func pwshFromInstalledVersions() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\PowerShellCore\InstalledVersions`, registry.READ)
	if err != nil {
		return ""
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return ""
	}
	var cands []pwshCandidate
	for _, name := range names {
		sub, err := registry.OpenKey(k, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		loc, _, lerr := sub.GetStringValue("InstallLocation")
		ver, _, _ := sub.GetStringValue("SemanticVersion")
		sub.Close()
		if lerr != nil || strings.TrimSpace(loc) == "" {
			continue
		}
		exe := filepath.Join(loc, "pwsh.exe")
		if !isFile(exe) {
			continue
		}
		maj, min, pat, pre := parsePwshVersion(ver)
		cands = append(cands, pwshCandidate{path: exe, major: maj, minor: min, patch: pat, preview: pre})
	}
	return pickHighestPwsh(cands)
}

// pwshFromAppPaths reads the (Default) value of HKLM\SOFTWARE\Microsoft\Windows\
// CurrentVersion\App Paths\pwsh.exe — a second registration the MSI writes.
func pwshFromAppPaths() string {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\pwsh.exe`, registry.QUERY_VALUE)
	if err != nil {
		return ""
	}
	defer k.Close()
	p, _, err := k.GetStringValue("")
	if err != nil {
		return ""
	}
	p = strings.Trim(strings.TrimSpace(p), `"`)
	if isFile(p) {
		return p
	}
	return ""
}
