// ownercheck -- one-shot route/DNS ownership findings from routediag.Analyze
// against the LIVE system. Read-only and non-elevated (iphlpapi reads only); it
// never mutates routes, DNS, config, or any process.
//
// Why it exists: the ownership monitor only logs WARN findings, so the Info
// verdict "Pilot owns default via TUN complement routes" (B101) never reaches
// watchdog.log. This tool prints the full finding set, so B101 (complement-CIDR
// ownership under route_exclude_address) can be confirmed against the real
// routing table without restarting the watchdog or reading the log.
//
// Usage:
//
//	bin/ownercheck.exe                       # text findings for the default profile
//	bin/ownercheck.exe -profile karing-openvpn-cisco
//	bin/ownercheck.exe -format json
//
// Exit codes: 0 = ran (regardless of finding levels), 2 = IO/config/snapshot error.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/routediag"
)

func levelName(l int) string {
	switch l {
	case routediag.LevelError:
		return "ERROR"
	case routediag.LevelWarn:
		return "WARN"
	default:
		return "INFO"
	}
}

func main() {
	configPath := flag.String("config", "./config.yaml", "path to config.yaml")
	profile := flag.String("profile", "", "active profile (default: cfg.DefaultProfile)")
	format := flag.String("format", "text", "output format: text|json")
	flag.Parse()

	abs, err := filepath.Abs(*configPath)
	if err == nil {
		*configPath = abs
	}
	cfg, warnings, err := config.Load(*configPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ownercheck: load config:", err)
		os.Exit(2)
	}
	prof := *profile
	if prof == "" {
		prof = cfg.DefaultProfile
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	snap, err := routediag.LiveSnapshot(ctx, 3*time.Second)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ownercheck: live snapshot:", err)
		os.Exit(2)
	}
	findings := routediag.Analyze(cfg, prof, snap)

	if *format == "json" {
		out := struct {
			Profile  string              `json:"profile"`
			Findings []routediag.Finding `json:"findings"`
		}{Profile: prof, Findings: findings}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
		return
	}

	fmt.Printf("ownercheck profile=%q (%d findings)\n", prof, len(findings))
	for _, w := range warnings {
		fmt.Printf("  [config warning] %s\n", w)
	}
	for _, f := range findings {
		client := ""
		if f.Client != "" {
			client = " {" + f.Client + "}"
		}
		fmt.Printf("  [%-5s] %s%s: %s\n", levelName(f.Level), f.Field, client, f.Message)
	}
}
