package main

import (
	"fmt"
	"os"

	"singbox-watchdog/internal/ui"
)

func main() {
	run := ui.RunDashboardPreview
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "dashboard":
			run = ui.RunDashboardPreview
		case "routing":
			run = ui.RunRoutingPreview
		case "loading", "loader", "startup":
			run = ui.RunLoadingPreview
		case "owner", "owner-snapshot":
			run = ui.RunOwnerSnapshotPreview
		case "switches", "switch", "toggles":
			run = ui.RunSwitchPreview
		case "track-glyphs", "glyphs", "rails":
			run = ui.RunTrackGlyphPreview
		case "production-probe":
			run = ui.RunProductionProbe
		case "config-picker", "picker":
			if err := ui.DumpConfigPickerPreview(os.Stdout, 110, 34); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			return
		case "hybrid-dump":
			outDir := "docs/dev/hybrid-previews"
			if err := ui.DumpHybridPreviews(outDir, []int{110, 150}); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			fmt.Printf("wrote hybrid format previews (F1-F4, all/problems, w110/w150) to %s/\n", outDir)
			return
		case "-h", "--help", "help":
			fmt.Fprintln(os.Stdout, "usage: go run ./cmd/ui-preview [dashboard|routing|loading|startup|owner|owner-snapshot|switches|track-glyphs|production-probe|hybrid-dump]")
			return
		default:
			fmt.Fprintf(os.Stderr, "unknown preview %q (want dashboard|routing|loading|startup|owner|owner-snapshot|switches|track-glyphs|production-probe)\n", os.Args[1])
			os.Exit(2)
		}
	}
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
