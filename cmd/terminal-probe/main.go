// terminal-probe draws the real TUI loader in this console and prints the
// console state it runs on: code pages, VT modes, font, color profile, spinner
// choice. It starts nothing and reads no config. Use it when glyphs or colors
// look wrong:
//
//	go run ./cmd/terminal-probe
package main

import (
	"fmt"
	"os"

	"singbox-watchdog/internal/ui"
)

func main() {
	if err := ui.RunProductionProbe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
