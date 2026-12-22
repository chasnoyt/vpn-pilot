// Package buildinfo exposes versioning metadata that is injected at link
// time. Both legacy (Number/Time) and current (Version/BuildNumber/BuildTime)
// variables are filled by scripts/build.ps1 and scripts/release.ps1 through
// -ldflags; Version always comes from the repository's VERSION file:
//
//	-X singbox-watchdog/internal/buildinfo.Version=<VERSION>
//	-X singbox-watchdog/internal/buildinfo.BuildNumber=<n>
//	-X singbox-watchdog/internal/buildinfo.BuildTime=<RFC3339>
//	-X singbox-watchdog/internal/buildinfo.Number=<n>      (legacy alias)
//	-X singbox-watchdog/internal/buildinfo.Time=<RFC3339>  (legacy alias)
//
// Tests override the variables in-process; see buildinfo_test.go.
package buildinfo

import (
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// Default values; the real ones are injected by -ldflags during a release
// build. Defaults are picked so a "go build" without ldflags still produces
// a sensible string for development.
var (
	// Version is the marketing version (e.g. "0.1"). Set via -ldflags.
	Version = "0.0"
	// BuildNumber is the monotonically incrementing build counter set by
	// scripts/build.ps1 (mirrors counters.watchdog_build in .build/state.json).
	BuildNumber = "0"
	// BuildTime is an RFC3339 timestamp of when the build was produced.
	BuildTime = ""

	// Number/Time are legacy aliases retained for the Label() rich-format
	// renderer in the TUI header. scripts/build.ps1 injects them in addition
	// to BuildNumber/BuildTime so both code paths stay in sync.
	Number = ""
	Time   = ""
)

// String returns the compact "vX.Y" version label rendered next to the
// product name in the TUI header. It always returns a value (falling back
// to "v0.0") so the header layout is stable. The build number lives in
// Label() — rendering both here caused a visible "v0.1 build 147 build #147"
// duplication next to the title.
func String() string {
	version := strings.TrimSpace(Version)
	if version == "" {
		version = "0.0"
	}
	return "v" + version
}

// Label returns the verbose "build #N, dd.mm HH:MM" label rendered alongside
// the title in the TUI header. Returns an empty string when the legacy
// metadata is missing or malformed so the header can omit it cleanly.
func Label() string {
	number := strings.TrimSpace(Number)
	if number == "" {
		number = strings.TrimSpace(BuildNumber)
	}
	stamp := strings.TrimSpace(Time)
	if stamp == "" {
		stamp = strings.TrimSpace(BuildTime)
	}
	if number == "" || stamp == "" {
		return ""
	}
	if n, err := strconv.Atoi(number); err != nil || n <= 0 {
		return ""
	}
	t, err := time.Parse(time.RFC3339, stamp)
	if err != nil {
		t, err = time.Parse(time.RFC3339Nano, stamp)
	}
	if err != nil {
		return ""
	}
	return "build #" + number + ", " + t.Format("02.01 15:04")
}

// Revision returns the VCS commit the binary was built from, as stamped by
// the go command (short form, "+dirty" when the tree had local changes), or
// "" when the build carried no VCS information (go run, -buildvcs=false).
func Revision() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ""
	}
	var rev string
	var dirty bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if rev != "" && dirty {
		rev += "+dirty"
	}
	return rev
}

// Describe is the one-line identity printed by `watchdog version`: product
// version, build label, commit and the exact Go toolchain (B127 — the
// toolchain is part of what a release promises).
func Describe() string {
	parts := []string{"vpn-pilot " + String()}
	if l := Label(); l != "" {
		parts = append(parts, "("+l+")")
	}
	if rev := Revision(); rev != "" {
		parts = append(parts, "commit "+rev)
	}
	parts = append(parts, runtime.Version(), runtime.GOOS+"/"+runtime.GOARCH)
	return strings.Join(parts, " ")
}
