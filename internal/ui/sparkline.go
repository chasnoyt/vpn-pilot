package ui

import (
	"strconv"
	"strings"
)

// Sparkline glyph ramps. Unicode uses U+2581..U+2588 (1/8th block ramp);
// ASCII uses a four-level visual ramp that survives terminals without VT/UTF
// support (or when the user forces WATCHDOG_TUI_SPINNER=ascii).
//
// Mono is a four-step shade ramp built only from WGL4 glyphs (U+2591..U+2593,
// U+2588), which every Windows console font carries — Consolas, Lucida
// Console, raster fonts. The 1/8th ramp is not in WGL4: Consolas draws
// U+2581..U+2583 and U+2585..U+2587 as missing-glyph boxes (seen 2026-11-17
// in a conhost window that inherited WT_SESSION and so kept its default font).
// Used when the console font lacks the 1/8 ramp (measured, not guessed by
// name) and in the black-and-white TUI, where shade density reads well.
const (
	sparklineLevelsUnicode = "▁▂▃▄▅▆▇█"
	sparklineLevelsMono    = "░▒▓█"
	sparklineLevelsASCII   = ".-=#"
)

// sparklineRamp picks the glyph ramp for the terminal; "" means hidden (the
// caller renders spaces). Explicit user choices win over auto-detection:
// hidden, then ASCII, then shades (font lacks the 1/8 ramp, or black-and-white
// profile), then full Unicode.
func sparklineRamp(spinnerEnv string, diag TerminalDiagnostics) string {
	switch selectSpinnerVariant(spinnerEnv, diag) {
	case spinnerVariantHidden:
		return ""
	case spinnerVariantASCII:
		return sparklineLevelsASCII
	}
	if diag.Monochrome || diag.RampGlyphsMissing != "" {
		return sparklineLevelsMono
	}
	return sparklineLevelsUnicode
}

// Sparkline renders a fixed-width string visualising up to width latest
// samples normalised to the maximum value in the window. Zero-valued samples
// render as a space (true "no signal" gap); positive values are mapped to
// the 8-level (unicode) or a 4-level (black-and-white shade / ASCII) ramp.
//
// Rules:
//   - When len(samples) > width, only the most recent width values are kept.
//   - When len(samples) < width, the line is left-padded with spaces so the
//     newest sample stays right-aligned (a buffer that just started filling
//     does not jitter under each tick).
//   - When width <= 0, returns "".
//   - When all samples are 0, returns a string of width spaces.
//
// Glyph selection goes through sparklineRamp (the spinner_policy logic —
// WATCHDOG_TUI_SPINNER override + terminal-diagnostic auto-detection — plus
// the black-and-white colour profile). When the user sets
// WATCHDOG_TUI_SPINNER=hidden (or "none" or "off"), the sparkline returns
// width spaces — preserves header cell-width but renders nothing, so legacy
// conhost / pwsh 5 with fonts missing the U+2581..U+2588 ramp stops showing
// broken-glyph boxes.
func Sparkline(samples []float64, width int) string {
	if width <= 0 {
		return ""
	}
	ramp := sparklineRamp(spinnerEnvValue(), CurrentTerminalDiagnostics())
	if ramp == "" {
		return strings.Repeat(" ", width)
	}
	return sparklineWithRamp(samples, width, ramp)
}

// SparklineGlyphs is the test-friendly variant that takes useUnicode
// explicitly instead of consulting the runtime spinner policy.
func SparklineGlyphs(samples []float64, width int, useUnicode bool) string {
	if useUnicode {
		return sparklineWithRamp(samples, width, sparklineLevelsUnicode)
	}
	return sparklineWithRamp(samples, width, sparklineLevelsASCII)
}

func sparklineWithRamp(samples []float64, width int, glyphs string) string {
	if width <= 0 {
		return ""
	}
	glyphRunes := []rune(glyphs)
	n := len(glyphRunes)

	start := 0
	if len(samples) > width {
		start = len(samples) - width
	}
	window := samples[start:]

	var max float64
	for _, v := range window {
		if v > max {
			max = v
		}
	}

	var b strings.Builder
	pad := width - len(window)
	for i := 0; i < pad; i++ {
		b.WriteByte(' ')
	}
	for _, v := range window {
		if v <= 0 || max == 0 {
			b.WriteByte(' ')
			continue
		}
		// Map (0, max] into [1, n] — never index 0 since 0 is reserved for
		// the "no signal" space character above.
		idx := int(v / max * float64(n))
		if idx < 1 {
			idx = 1
		} else if idx > n {
			idx = n
		}
		b.WriteRune(glyphRunes[idx-1])
	}
	return b.String()
}

// FormatRate renders a byte-per-second rate as a compact 2–5 character label
// suitable for the header bandwidth indicator: "0", "12B", "1.2K", "999K",
// "1.2M", "12M", "1.2G". Negative values clamp to 0.
func FormatRate(bytesPerSec float64) string {
	if bytesPerSec <= 0 {
		return "0"
	}
	switch {
	case bytesPerSec < 1024:
		return formatRateUnit(bytesPerSec, "B")
	case bytesPerSec < 1024*1024:
		return formatRateUnit(bytesPerSec/1024, "K")
	case bytesPerSec < 1024*1024*1024:
		return formatRateUnit(bytesPerSec/(1024*1024), "M")
	default:
		return formatRateUnit(bytesPerSec/(1024*1024*1024), "G")
	}
}

func formatRateUnit(v float64, suffix string) string {
	if v >= 10 {
		return strconv.Itoa(int(v)) + suffix
	}
	// One decimal at low magnitudes so 1.2K and 5.7M are readable.
	return strconv.FormatFloat(v, 'f', 1, 64) + suffix
}
