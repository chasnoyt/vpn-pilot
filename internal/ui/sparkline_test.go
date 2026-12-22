package ui

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/consolehost"
)

func TestSparkline_Empty(t *testing.T) {
	if got := SparklineGlyphs(nil, 5, true); got != "     " {
		t.Errorf("nil samples: %q", got)
	}
	if got := SparklineGlyphs(nil, 0, true); got != "" {
		t.Errorf("zero width: %q", got)
	}
}

func TestSparkline_AllZero(t *testing.T) {
	got := SparklineGlyphs([]float64{0, 0, 0, 0}, 4, true)
	if got != "    " {
		t.Errorf("all-zero should be spaces, got %q", got)
	}
}

func TestSparkline_LeftPadsShortInput(t *testing.T) {
	got := SparklineGlyphs([]float64{5, 5}, 5, true)
	if !strings.HasPrefix(got, "   ") {
		t.Errorf("expected 3 leading spaces, got %q", got)
	}
	if len([]rune(got)) != 5 {
		t.Errorf("unicode rune length = %d, want 5", len([]rune(got)))
	}
}

func TestSparkline_TruncatesLongInput(t *testing.T) {
	samples := make([]float64, 20)
	for i := range samples {
		samples[i] = float64(i + 1)
	}
	got := SparklineGlyphs(samples, 5, true)
	if len([]rune(got)) != 5 {
		t.Errorf("rune length: %d", len([]rune(got)))
	}
	last := []rune(got)[4]
	if string(last) != "█" {
		t.Errorf("last rune = %q, want full block", string(last))
	}
}

func TestSparkline_UnicodeRamp(t *testing.T) {
	got := SparklineGlyphs([]float64{1, 2, 3, 4, 5, 6, 7, 8}, 8, true)
	want := "▁▂▃▄▅▆▇█"
	if got != want {
		t.Errorf("ramp: got %q want %q", got, want)
	}
}

func TestSparkline_ASCIIRamp(t *testing.T) {
	got := SparklineGlyphs([]float64{1, 2, 3, 4}, 4, false)
	if len(got) != 4 {
		t.Errorf("len = %d", len(got))
	}
	for _, r := range got {
		if !strings.ContainsRune(sparklineLevelsASCII, r) {
			t.Errorf("rune %q not in ASCII ramp", string(r))
		}
	}
}

func TestSparkline_HiddenReturnsSpaces(t *testing.T) {
	t.Setenv("WATCHDOG_TUI_SPINNER", "hidden")
	got := Sparkline([]float64{1, 2, 3, 4, 5}, 5)
	if got != "     " {
		t.Errorf("hidden mode: got %q, want 5 spaces", got)
	}
	if len([]rune(got)) != 5 {
		t.Errorf("hidden mode width preserved: got %d runes, want 5", len([]rune(got)))
	}
	// Zero width still returns empty even in hidden mode.
	if got := Sparkline([]float64{1, 2}, 0); got != "" {
		t.Errorf("zero width hidden: got %q, want empty", got)
	}
}

func TestSparkline_NoneAlias(t *testing.T) {
	t.Setenv("WATCHDOG_TUI_SPINNER", "none")
	if got := Sparkline([]float64{1, 2, 3}, 3); got != "   " {
		t.Errorf("none alias: got %q, want 3 spaces", got)
	}
}

// wgl4BlockGlyphs is every block/shade glyph in WGL4 — the set every Windows
// console font (Consolas, Lucida Console, raster) draws. The 1/8th ramp
// U+2581..U+2587 is not in it.
const wgl4BlockGlyphs = "▀▄█▌▐░▒▓"

func TestSparklineRamp_BlackAndWhiteUsesWGL4Glyphs(t *testing.T) {
	mono := TerminalDiagnostics{Prepared: true, OutputCPAfter: utf8CodePage, Monochrome: true}
	if got := sparklineRamp("", mono); got != sparklineLevelsMono {
		t.Fatalf("monochrome ramp = %q, want %q", got, sparklineLevelsMono)
	}
	for _, r := range sparklineLevelsMono {
		if !strings.ContainsRune(wgl4BlockGlyphs, r) {
			t.Errorf("mono ramp glyph %q (U+%04X) is outside WGL4; Consolas draws it as a box", string(r), r)
		}
	}
	// 2026-11-17 regression: header strip "↑2.0K" + boxes in the B/W window.
	got := sparklineWithRamp([]float64{1, 3, 8, 5, 2, 0, 4, 6}, 8, sparklineRamp("", mono))
	for i, r := range got {
		if r != ' ' && !strings.ContainsRune(wgl4BlockGlyphs, r) {
			t.Errorf("rune %d = %q (U+%04X) outside WGL4 in %q", i, string(r), r, got)
		}
	}
	if want := "░░█▒░ ▒▓"; got != want {
		t.Errorf("mono sparkline = %q, want %q", got, want)
	}
}

func TestSparklineRamp_Selection(t *testing.T) {
	color := TerminalDiagnostics{Prepared: true, OutputCPAfter: utf8CodePage}
	mono := color
	mono.Monochrome = true
	consolasConhost := color
	consolasConhost.Console = consolehost.ClassicWindow
	consolasConhost.FontAfter = "Consolas"
	consolasConhost.RampGlyphsMissing = "▁▂▃▅▆▇"
	cascadiaConhost := color
	cascadiaConhost.Console = consolehost.ClassicWindow
	cascadiaConhost.FontAfter = "Cascadia Mono"
	cases := []struct {
		name string
		env  string
		diag TerminalDiagnostics
		want string
	}{
		{"colour terminal keeps 1/8 ramp", "", color, sparklineLevelsUnicode},
		{"colour conhost on a font without the 1/8 ramp gets shades", "", consolasConhost, sparklineLevelsMono},
		{"colour conhost on Cascadia Mono keeps 1/8 ramp", "", cascadiaConhost, sparklineLevelsUnicode},
		{"unprepared (tests, previews) keeps 1/8 ramp", "", TerminalDiagnostics{}, sparklineLevelsUnicode},
		{"black-and-white gets shade ramp", "", mono, sparklineLevelsMono},
		{"explicit unicode in B/W still avoids missing glyphs", "unicode", mono, sparklineLevelsMono},
		{"ascii request wins over B/W", "ascii", mono, sparklineLevelsASCII},
		{"hidden-force wins over B/W", "hidden-force", mono, ""},
	}
	for _, tc := range cases {
		if got := sparklineRamp(tc.env, tc.diag); got != tc.want {
			t.Errorf("%s: ramp = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestSparkline_UsesMonoRampFromTerminalDiagnostics(t *testing.T) {
	orig := currentTerminalDiagnostics
	defer func() { currentTerminalDiagnostics = orig }()
	t.Setenv("WATCHDOG_TUI_SPINNER", "")
	currentTerminalDiagnostics = TerminalDiagnostics{Prepared: true, OutputCPAfter: utf8CodePage, Monochrome: true}
	if got := Sparkline([]float64{1, 2, 3, 4}, 4); got != "░▒▓█" {
		t.Errorf("Sparkline in B/W = %q, want %q", got, "░▒▓█")
	}
}

func TestSparkline_NegativeAsBlank(t *testing.T) {
	got := SparklineGlyphs([]float64{-1, 5, -2, 10}, 4, true)
	runes := []rune(got)
	if string(runes[0]) != " " {
		t.Errorf("negative should render as space, got %q", string(runes[0]))
	}
	if string(runes[2]) != " " {
		t.Errorf("negative should render as space, got %q", string(runes[2]))
	}
}

func TestFormatRate(t *testing.T) {
	cases := map[string]struct {
		in   float64
		want string
	}{
		"zero":         {0, "0"},
		"negative":     {-5, "0"},
		"1B":           {1, "1.0B"},
		"500B":         {500, "500B"},
		"1K":           {1024, "1.0K"},
		"1.5K":         {1024 + 512, "1.5K"},
		"15K":          {1024 * 15, "15K"},
		"1M":           {1024 * 1024, "1.0M"},
		"50M":          {1024 * 1024 * 50, "50M"},
		"1.5G":         {1024 * 1024 * 1024 * 1.5, "1.5G"},
		"big multiple": {1024 * 1024 * 100, "100M"},
	}
	for name, tc := range cases {
		if got := FormatRate(tc.in); got != tc.want {
			t.Errorf("%s: got %q want %q", name, got, tc.want)
		}
	}
}
