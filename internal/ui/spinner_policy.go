package ui

import (
	"os"
	"strings"

	"charm.land/bubbles/v2/spinner"
)

type spinnerVariant int

const (
	spinnerVariantUnicode spinnerVariant = iota
	spinnerVariantASCII
	// spinnerVariantHidden suppresses decorative glyphs entirely instead of
	// substituting an ASCII ramp. Picked when WATCHDOG_TUI_SPINNER is set to
	// "hidden", "none", or "off" — for legacy conhost / pwsh 5 setups where
	// even the U+2581..U+2588 block ramp is missing from the console font and
	// "." / "=" / "#" ASCII fallback reads as visual noise in the header strip.
	spinnerVariantHidden
)

func spinnerEnvValue() string {
	return os.Getenv("WATCHDOG_TUI_SPINNER")
}

func newProductionSpinner(diag TerminalDiagnostics) spinner.Model {
	s := spinner.New()
	switch selectSpinnerVariant(spinnerEnvValue(), diag) {
	case spinnerVariantASCII, spinnerVariantHidden:
		// In hidden mode we still need a spinner to indicate loading; the
		// ASCII line spinner is the least visually noisy that still works in
		// any console font.
		s.Spinner = spinner.Line
	default:
		s.Spinner = spinner.Dot
	}
	s.Style = stStyleWarn
	return s
}

func selectSpinnerVariant(env string, diag TerminalDiagnostics) spinnerVariant {
	switch strings.ToLower(strings.TrimSpace(env)) {
	case "hidden", "none", "off":
		// Hidden mode is meant for legacy conhost / pwsh 5 setups where the
		// console font lacks the U+2581..U+2588 ramp. Windows Terminal sets
		// WT_SESSION and renders block glyphs fine — when we detect WT, the
		// User-scope env var doesn't degrade modern terminal sessions. To
		// FORCE hidden in WT too, use the "hidden-force" alias below.
		if !diag.InWindowsTerminal() {
			return spinnerVariantHidden
		}
		// Fall through to auto-detect (unicode unless UTF-8 is broken).
	case "hidden-force":
		return spinnerVariantHidden
	case "ascii":
		return spinnerVariantASCII
	case "unicode":
		return spinnerVariantUnicode
	}
	if diag.Prepared && !diag.UnicodeOutputOK() {
		return spinnerVariantASCII
	}
	return spinnerVariantUnicode
}

func selectedSpinnerLabel(env string, diag TerminalDiagnostics) string {
	requested := strings.ToLower(strings.TrimSpace(env))
	if requested == "" {
		requested = "auto"
	}
	switch selectSpinnerVariant(env, diag) {
	case spinnerVariantHidden:
		return requested + " -> hidden"
	case spinnerVariantASCII:
		return requested + " -> ascii"
	default:
		return requested + " -> unicode"
	}
}

func shouldUseASCIIGlyphs() bool {
	return selectSpinnerVariant(spinnerEnvValue(), CurrentTerminalDiagnostics()) == spinnerVariantASCII
}

// shouldHideGlyphs reports whether the user has opted out of decorative
// glyphs altogether (sparkline ramps, fill bars). Called from Sparkline and
// terminalSafeGlyphs. Distinct from shouldUseASCIIGlyphs: ASCII mode shows
// "."/"-"/"="/"#" — Hidden mode shows spaces and lets the header layout
// breathe instead.
func shouldHideGlyphs() bool {
	return selectSpinnerVariant(spinnerEnvValue(), CurrentTerminalDiagnostics()) == spinnerVariantHidden
}
