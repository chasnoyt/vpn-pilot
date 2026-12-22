package ui

import (
	"testing"

	"singbox-watchdog/internal/consolehost"
)

func TestSelectSpinnerVariant(t *testing.T) {
	tests := []struct {
		name string
		env  string
		diag TerminalDiagnostics
		want spinnerVariant
	}{
		{name: "env hidden no WT", env: "hidden", diag: TerminalDiagnostics{}, want: spinnerVariantHidden},
		{name: "env none no WT", env: "none", diag: TerminalDiagnostics{}, want: spinnerVariantHidden},
		{name: "env off no WT", env: "off", diag: TerminalDiagnostics{}, want: spinnerVariantHidden},
		{name: "env HIDDEN uppercase no WT", env: "HIDDEN", diag: TerminalDiagnostics{}, want: spinnerVariantHidden},
		{name: "env trailing space no WT", env: "hidden ", diag: TerminalDiagnostics{}, want: spinnerVariantHidden},
		{
			name: "env hidden + WT_SESSION → unicode (auto)",
			env:  "hidden",
			diag: TerminalDiagnostics{
				Prepared:      true,
				OutputCPAfter: 65001,
				WTSession:     "{a4f8d3e2-1234-5678-9abc-def012345678}",
			},
			want: spinnerVariantUnicode,
		},
		{
			name: "env none + WT_SESSION → unicode (auto)",
			env:  "none",
			diag: TerminalDiagnostics{Prepared: true, OutputCPAfter: 65001, WTSession: "wt-id"},
			want: spinnerVariantUnicode,
		},
		{
			name: "env hidden + WT_SESSION inherited by a conhost window → hidden",
			env:  "hidden",
			diag: TerminalDiagnostics{Prepared: true, OutputCPAfter: 65001, WTSession: "wt-id", Console: consolehost.ClassicWindow},
			want: spinnerVariantHidden,
		},
		{
			name: "conhost font setup failed with inherited WT_SESSION → ASCII",
			env:  "",
			diag: TerminalDiagnostics{Prepared: true, OutputCPAfter: 65001, WTSession: "wt-id", Console: consolehost.ClassicWindow, SetFontErr: "console host did not apply Consolas"},
			want: spinnerVariantASCII,
		},
		{
			name: "env hidden-force + WT_SESSION → still hidden",
			env:  "hidden-force",
			diag: TerminalDiagnostics{Prepared: true, OutputCPAfter: 65001, WTSession: "wt-id"},
			want: spinnerVariantHidden,
		},
		{
			name: "env hidden-force no WT → hidden",
			env:  "hidden-force",
			diag: TerminalDiagnostics{},
			want: spinnerVariantHidden,
		},
		{name: "env ascii", env: "ascii", want: spinnerVariantASCII},
		{name: "env unicode", env: "unicode", want: spinnerVariantUnicode},
		{name: "env empty + unprepared diag", env: "", diag: TerminalDiagnostics{}, want: spinnerVariantUnicode},
		{
			name: "env empty + prepared utf8 ok",
			env:  "",
			diag: TerminalDiagnostics{
				Prepared:       true,
				OutputCPAfter:  65001,
				StdoutVTAfter:  4, // ENABLE_VIRTUAL_TERMINAL_PROCESSING
				SetStdoutVTErr: "",
			},
			want: spinnerVariantUnicode,
		},
		{
			name: "env empty + prepared utf8 broken falls back to ASCII (not Hidden)",
			env:  "",
			diag: TerminalDiagnostics{
				Prepared:      true,
				OutputCPAfter: 437, // OEM-US, not UTF-8
			},
			want: spinnerVariantASCII,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := selectSpinnerVariant(tt.env, tt.diag); got != tt.want {
				t.Errorf("selectSpinnerVariant(%q) = %d, want %d", tt.env, got, tt.want)
			}
		})
	}
}

func TestSelectedSpinnerLabel(t *testing.T) {
	tests := []struct {
		env  string
		want string
	}{
		{env: "", want: "auto -> unicode"},
		{env: "hidden", want: "hidden -> hidden"},
		{env: "none", want: "none -> hidden"},
		{env: "off", want: "off -> hidden"},
		{env: "ascii", want: "ascii -> ascii"},
		{env: "unicode", want: "unicode -> unicode"},
	}
	diag := TerminalDiagnostics{} // unprepared — default unicode
	for _, tt := range tests {
		t.Run(tt.env, func(t *testing.T) {
			if got := selectedSpinnerLabel(tt.env, diag); got != tt.want {
				t.Errorf("selectedSpinnerLabel(%q) = %q, want %q", tt.env, got, tt.want)
			}
		})
	}
}

func TestShouldHideGlyphsRespectsEnv(t *testing.T) {
	t.Setenv("WATCHDOG_TUI_SPINNER", "hidden")
	if !shouldHideGlyphs() {
		t.Errorf("shouldHideGlyphs() = false with env=hidden, want true")
	}
	if shouldUseASCIIGlyphs() {
		t.Errorf("shouldUseASCIIGlyphs() = true with env=hidden, want false (distinct mode)")
	}
}

func TestShouldHideGlyphsDefaultOff(t *testing.T) {
	t.Setenv("WATCHDOG_TUI_SPINNER", "")
	if shouldHideGlyphs() {
		t.Errorf("shouldHideGlyphs() = true with empty env, want false (hidden is opt-in)")
	}
}
