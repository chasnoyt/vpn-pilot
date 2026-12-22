// Package sysexe resolves privileged system executables to absolute paths
// under %SystemRoot% (B69b). The watchdog runs elevated; spawning
// powershell/pnputil/netstat/taskkill by bare name means a writable PATH
// entry ahead of System32 could shadow them with arbitrary code. Resolving
// to the canonical location removes that surface.
//
// For "powershell" the resolver prefers PowerShell 7 (pwsh.exe) when it is
// installed machine-wide, discovered ONLY from the HKLM-registered install
// location (admin-only-writable, hence as trustworthy as System32). It never
// resolves pwsh through PATH or a per-user location such as the WindowsApps
// shim — that would reintroduce the B69b escalation vector. When no trusted
// pwsh is found it falls back to the canonical Windows PowerShell 5.1 path.
// Set WATCHDOG_PS_HOST=windows to force 5.1.
//
// Best-effort by design: when SystemRoot is unset or the canonical file is
// missing (exotic SKU), the bare name is returned and the OS PATH lookup
// behaves exactly as before — never break startup over hardening.
package sysexe

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// resolved caches lookups — call sites run in loops (guards, watchers).
var (
	mu       sync.Mutex
	resolved = map[string]string{}
)

// Path returns the absolute path of a well-known system executable, or the
// bare name when it cannot be resolved. Accepts names with or without .exe.
func Path(name string) string {
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), ".exe"))
	mu.Lock()
	defer mu.Unlock()
	if p, ok := resolved[key]; ok {
		return p
	}
	p := resolve(key, name)
	resolved[key] = p
	return p
}

func resolve(key, original string) string {
	root := systemRoot()
	if key == "powershell" {
		if p := preferredPowerShell(root); p != "" {
			return p
		}
		return original
	}
	if root == "" {
		return original
	}
	candidate := filepath.Join(root, "System32", key+".exe")
	if isFile(candidate) {
		return candidate
	}
	return original
}

func systemRoot() string {
	if r := os.Getenv("SystemRoot"); r != "" {
		return r
	}
	return os.Getenv("windir")
}

func isFile(p string) bool {
	info, err := os.Stat(p)
	return err == nil && !info.IsDir()
}

// preferredPowerShell returns pwsh 7 (from the trusted HKLM install location)
// when available, else the canonical Windows PowerShell 5.1 path under
// System32, else "" so the caller falls back to the bare name. Both candidates
// come from admin-only-writable provenance, preserving the B69b property (see
// the package doc). WATCHDOG_PS_HOST=windows forces 5.1.
func preferredPowerShell(root string) string {
	if !strings.EqualFold(os.Getenv("WATCHDOG_PS_HOST"), "windows") {
		if p := pwsh7Path(); p != "" {
			return p
		}
	}
	if root != "" {
		candidate := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
		if isFile(candidate) {
			return candidate
		}
	}
	return ""
}

// ResetCacheForTest clears the resolution cache so tests can vary
// SystemRoot. Not for production use.
func ResetCacheForTest() {
	mu.Lock()
	defer mu.Unlock()
	resolved = map[string]string{}
}
