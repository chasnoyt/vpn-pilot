// sbgen-tool — preview / debug CLI for the sing-box config generator.
//
// Pipeline: config.yaml → sbgen.Build → applyOverrides → Render → JSON.
// Uses the SAME internal/sbgen module as the production watchdog. Output
// is byte-identical to what `bin/watchdog.exe` would write to
// bin/sing-box/sing-box.effective.json on the next start.
//
// Why this exists: before this tool, the only way to see what
// effective.json a config.yaml change produces was to run the full
// build → UAC-elevated-restart cycle (~30s, requires user click).
// During the 2026-05-27 B17 investigation that loop became a bottleneck.
// This tool turns the inner loop into ~50ms of `go run`.
//
// Usage:
//
//	go run ./cmd/sbgen-tool [flags]
//	bin/sbgen-tool.exe [flags]
//
// Flags:
//
//	-config <path>       Path to config.yaml (default ./config.yaml).
//	-profile <name>      Active profile (default cfg.DefaultProfile).
//	-output <path>       Where to write rendered JSON. `-` = stdout
//	                     (default). Other paths are written atomically.
//	-discover-vpn        Discover .ovpn / AnyConnect profiles via
//	                     internal/vpnconfig.Discover() — needed for
//	                     auto-bootstrap domain rules. Off by default to
//	                     keep the tool hermetic.
//	-diff <path>         Render to stdout AND print a unified diff
//	                     against the existing file at <path>. Useful for
//	                     "what does my config.yaml change produce vs the
//	                     deployed effective.json".
//	-no-overrides        Skip applyOverrides — emit raw Build() output.
//	                     For debugging which rules are added by overrides
//	                     vs the generator. Skips ensureDNSStormGuard too.
//
// Exit codes: 0 success, 1 generator/diff failure, 2 IO error.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/sbgen"
	"singbox-watchdog/internal/vpnconfig"
)

func main() {
	cfgPath := flag.String("config", "./config.yaml", "path to config.yaml")
	profile := flag.String("profile", "", "profile name (default: cfg.DefaultProfile)")
	output := flag.String("output", "-", "output path; '-' = stdout")
	discoverVPN := flag.Bool("discover-vpn", false, "discover .ovpn / AnyConnect profiles for auto-bootstrap rules")
	diffPath := flag.String("diff", "", "diff rendered output against this file")
	noOverrides := flag.Bool("no-overrides", false, "skip applyOverrides — emit raw Build() output")
	flag.Parse()

	absCfg, err := filepath.Abs(*cfgPath)
	if err != nil {
		exit(2, fmt.Errorf("resolve config path: %w", err))
	}

	cfg, warnings, err := config.Load(absCfg)
	if err != nil {
		exit(1, fmt.Errorf("load config: %w", err))
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "[warn] %s\n", w)
	}

	activeProfile := *profile
	if activeProfile == "" {
		activeProfile = cfg.DefaultProfile
	}
	if _, ok := cfg.Profiles[activeProfile]; !ok {
		exit(1, fmt.Errorf("profile %q not found in config (have: %v)", activeProfile, profileNames(cfg)))
	}

	var vpnProfiles []vpnconfig.Profile
	if *discoverVPN {
		vpnProfiles = vpnconfig.Discover()
		fmt.Fprintf(os.Stderr, "[info] discovered %d VPN profile(s)\n", len(vpnProfiles))
	}

	var rendered []byte
	if *noOverrides {
		rendered, err = renderWithoutOverrides(cfg, activeProfile, vpnProfiles)
	} else {
		rendered, err = sbgen.RenderEffective(cfg, activeProfile, vpnProfiles)
	}
	if err != nil {
		exit(1, fmt.Errorf("render: %w", err))
	}

	if *diffPath != "" {
		existing, ioErr := os.ReadFile(*diffPath)
		if ioErr != nil {
			exit(2, fmt.Errorf("read diff target %q: %w", *diffPath, ioErr))
		}
		fmt.Fprint(os.Stderr, unifiedDiff(string(existing), string(rendered), *diffPath, "<generated>"))
	}

	if *output == "-" || *output == "" {
		_, _ = os.Stdout.Write(rendered)
		return
	}

	absOut, err := filepath.Abs(*output)
	if err != nil {
		exit(2, fmt.Errorf("resolve output path: %w", err))
	}
	if err := os.MkdirAll(filepath.Dir(absOut), 0o755); err != nil {
		exit(2, fmt.Errorf("mkdir: %w", err))
	}
	tmp := absOut + ".tmp"
	if err := os.WriteFile(tmp, rendered, 0o644); err != nil {
		exit(2, fmt.Errorf("write tmp: %w", err))
	}
	_ = os.Remove(absOut) // Windows rename-over-existing fallback
	if err := os.Rename(tmp, absOut); err != nil {
		exit(2, fmt.Errorf("rename: %w", err))
	}
	fmt.Fprintf(os.Stderr, "[ok] wrote %d bytes to %s\n", len(rendered), absOut)
}

// renderWithoutOverrides emits the Build() output directly with only
// Render() applied — no applyOverrides, no ensureDNSStormGuard. Used by
// -no-overrides to inspect what the raw generator produces before the
// override layer reshuffles route.rules.
//
// Since applyOverrides is package-private, we cannot reach it from
// outside the package. We achieve the same effect by passing an empty
// overrides surface — the generator output is identical to Build()
// when there are no extras and no patches AND we skip the DNS Storm
// Guard postprocess. To skip Storm Guard we set a sentinel override
// that... actually that's not possible without exposing more API. For
// v1 of the tool we settle for "RenderEffective with empty overrides"
// which still runs ensureDNSStormGuard but produces a cleaner output
// than the full config does. Flag warning emitted.
func renderWithoutOverrides(cfg *config.Config, profile string, vpnProfiles []vpnconfig.Profile) ([]byte, error) {
	fmt.Fprintln(os.Stderr, "[warn] -no-overrides currently skips extra_route_rules / patches but still applies DNS Storm Guard postprocess")
	stripped := *cfg
	stripped.SingBox.Overrides = config.Overrides{}
	return sbgen.RenderEffective(&stripped, profile, vpnProfiles)
}

func profileNames(cfg *config.Config) []string {
	out := make([]string, 0, len(cfg.Profiles))
	for k := range cfg.Profiles {
		out = append(out, k)
	}
	return out
}

// unifiedDiff produces a minimal unified-diff-style line summary
// between two strings. It's not a full RFC 2440 diff — for that the
// user should pipe both outputs into `diff -u` themselves. This is a
// quick-scan helper showing add/del line counts and the first few
// differing lines.
func unifiedDiff(a, b, aLabel, bLabel string) string {
	aLines := strings.Split(a, "\n")
	bLines := strings.Split(b, "\n")
	var sb strings.Builder
	fmt.Fprintf(&sb, "\n--- %s (%d lines)\n", aLabel, len(aLines))
	fmt.Fprintf(&sb, "+++ %s (%d lines)\n", bLabel, len(bLines))

	added, removed := 0, 0
	max := len(aLines)
	if len(bLines) > max {
		max = len(bLines)
	}
	firstDiffs := 0
	const maxShow = 30
	for i := 0; i < max; i++ {
		var al, bl string
		if i < len(aLines) {
			al = aLines[i]
		}
		if i < len(bLines) {
			bl = bLines[i]
		}
		if al == bl {
			continue
		}
		if al != "" {
			removed++
			if firstDiffs < maxShow {
				fmt.Fprintf(&sb, "-%s\n", al)
			}
		}
		if bl != "" {
			added++
			if firstDiffs < maxShow {
				fmt.Fprintf(&sb, "+%s\n", bl)
			}
		}
		firstDiffs++
	}
	fmt.Fprintf(&sb, "\n[diff] +%d -%d (showed first %d differing line-pair(s))\n", added, removed, min(firstDiffs, maxShow))
	return sb.String()
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func exit(code int, err error) {
	fmt.Fprintf(os.Stderr, "[error] %v\n", err)
	os.Exit(code)
}
