package doctor

// B50 Phase 1 — browser DoH detection (alert-only).
//
// Chrome/Edge (`dns_over_https.mode = "secure" | "automatic"`) and Firefox
// (`network.trr.mode in {2,3,5}`) bypass the Windows resolver and tunnel DNS
// directly to public DoH endpoints (1.1.1.1, 8.8.8.8, dns.google). When
// sing-box is doing split-DNS, those queries leak around our policy:
// internal corp names start resolving as public NXDOMAIN and the user has
// no obvious "why is the intranet broken" signal.
//
// Phase 1 is purely informational — emit a LevelWarn per browser that has
// DoH enabled, suggesting either toggle-off in browser settings or a
// declarative DoH block via routing.rules (covered by B55a; Phase 2). No
// blocking action is taken here.
//
// Best-effort throughout: missing browser, missing files, malformed
// content — never an error, never a panic, never a Finding. The user can
// have any combination of browsers installed (or none), prefs files can
// be locked while a session is running, JSON state files can be partially
// written during launch — silence is the right answer for all of these.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"singbox-watchdog/internal/config"
)

// browserDoHPathsFn is the seam for tests. Returns the (appDataRoaming,
// appDataLocal) pair Run uses to locate browser profiles. Default reads
// %APPDATA% / %LOCALAPPDATA% from the environment; tests inject a temp
// directory pair.
var browserDoHPathsFn = func() (appData, localAppData string) {
	return os.Getenv("APPDATA"), os.Getenv("LOCALAPPDATA")
}

// firefoxTRRModeRe matches `user_pref("network.trr.mode", N)` allowing any
// reasonable whitespace shape Firefox emits in prefs.js. Captures N as
// group 1. We accept 0..9 here and validate the "leaks DNS" subset (2/3/5)
// in the caller — keeps the regex simple and resilient to future modes.
var firefoxTRRModeRe = regexp.MustCompile(`user_pref\(\s*"network\.trr\.mode"\s*,\s*([0-9]+)\s*\)`)

// checkBrowserDoH — B50 Phase 1. Scans Firefox prefs.js and Chrome/Edge
// Local State files for DoH-enabled settings; emits one LevelWarn per
// browser vendor that has DoH on. Never returns errors — all I/O is
// wrapped to swallow failures (best-effort).
//
// cfg is currently unused — the check is config-independent (we don't
// gate it on routing/dns mode because Phase 1 is informational regardless
// of how sing-box is set up; a user running pass-through mode still wants
// to know their browser is going around their DNS choice). Kept in the
// signature for symmetry with other checks and forward compatibility
// (Phase 2 may want to suppress this finding when B55a DoH-block rules
// are already present in routing.rules).
func checkBrowserDoH(cfg *config.Config, sys System) []Finding {
	_ = cfg
	_ = sys
	appData, localAppData := browserDoHPathsFn()

	var out []Finding
	if firefoxDoHEnabled(appData) {
		out = append(out, browserDoHFinding("firefox", "Firefox"))
	}
	if chromiumDoHEnabled(localAppData, filepath.Join("Google", "Chrome", "User Data", "Local State")) {
		out = append(out, browserDoHFinding("chrome", "Chrome"))
	}
	if chromiumDoHEnabled(localAppData, filepath.Join("Microsoft", "Edge", "User Data", "Local State")) {
		out = append(out, browserDoHFinding("edge", "Edge"))
	}
	return out
}

func browserDoHFinding(vendorKey, vendorLabel string) Finding {
	return Finding{
		Level: LevelWarn,
		Field: "browser.doh." + vendorKey,
		Message: fmt.Sprintf(
			"%s has DoH enabled — split-DNS may silently leak; internal corp names may resolve as public NXDOMAIN",
			vendorLabel,
		),
		Suggestion: fmt.Sprintf(
			"disable DoH in %s settings, OR set dns.force_system_resolver: true (auto mode) to block known DoH endpoints declaratively (B50.2)",
			vendorLabel,
		),
	}
}

// firefoxDoHEnabled walks %APPDATA%/Mozilla/Firefox/Profiles/*/prefs.js and
// reports whether ANY profile sets network.trr.mode to a DoH-active value
// (2 = TRR-first / DoH with fallback, 3 = TRR-only, 5 = TRR-only-no-fallback).
// Mode 0 (off), 1 (race resolver, deprecated), and 4 (echo) do not bypass
// the Windows resolver in the way Phase 1 cares about.
//
// Multiple profiles: if any single profile has DoH on, we report. There's
// no good way to know which profile the user actually launches.
func firefoxDoHEnabled(appData string) bool {
	if appData == "" {
		return false
	}
	profilesDir := filepath.Join(appData, "Mozilla", "Firefox", "Profiles")
	entries, err := os.ReadDir(profilesDir)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		prefs := filepath.Join(profilesDir, e.Name(), "prefs.js")
		if firefoxPrefsFileHasDoH(prefs) {
			return true
		}
	}
	return false
}

func firefoxPrefsFileHasDoH(path string) bool {
	// Cap the read so a pathological prefs.js (corrupt / huge) can't blow up
	// the doctor pass. Real prefs.js files are O(50–200KB); 4MB is
	// comfortable headroom.
	const maxPrefsBytes = 4 * 1024 * 1024
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	data := make([]byte, maxPrefsBytes)
	n, _ := f.Read(data)
	if n <= 0 {
		return false
	}
	for _, m := range firefoxTRRModeRe.FindAllSubmatch(data[:n], -1) {
		if len(m) < 2 {
			continue
		}
		mode := strings.TrimSpace(string(m[1]))
		switch mode {
		case "2", "3", "5":
			return true
		}
	}
	return false
}

// chromiumDoHEnabled parses a Chrome-family "Local State" JSON file and
// reports whether dns_over_https.mode is "secure" or "automatic". Missing
// file, parse error, missing key, unexpected types — all treated as "not
// enabled" (returns false), never panic.
//
// "Local State" is a JSON object that looks like:
//
//	{
//	  "browser": {...},
//	  "dns_over_https": { "mode": "secure", "templates": "..." },
//	  ...
//	}
//
// We decode into a minimal struct to avoid pulling unrelated keys into
// memory. encoding/json is forgiving about missing fields (zero-valued)
// but strict about malformed JSON — we swallow that explicitly.
//
// "mode" values per Chromium source:
//
//	"off"        — DoH disabled (don't warn)
//	"automatic"  — opportunistic upgrade to a known-mapped DoH provider
//	               (warn: real DoH happens when ISP DNS is in the map)
//	"secure"     — DoH forced (warn)
//
// We treat "automatic" as warn because Chrome ships with a pre-populated
// map (Google Public DNS, Cloudflare, Quad9, etc.) — a substantial slice
// of users get real DoH from "automatic" without realising.
func chromiumDoHEnabled(localAppData, rel string) bool {
	if localAppData == "" {
		return false
	}
	path := filepath.Join(localAppData, rel)
	return chromiumLocalStateHasDoH(path)
}

func chromiumLocalStateHasDoH(path string) bool {
	const maxLocalStateBytes = 16 * 1024 * 1024
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	buf := make([]byte, maxLocalStateBytes)
	n, _ := f.Read(buf)
	if n <= 0 {
		return false
	}
	var state struct {
		DNSOverHTTPS struct {
			Mode string `json:"mode"`
		} `json:"dns_over_https"`
	}
	if err := json.Unmarshal(buf[:n], &state); err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(state.DNSOverHTTPS.Mode)) {
	case "secure", "automatic":
		return true
	}
	return false
}
