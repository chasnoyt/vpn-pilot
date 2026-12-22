package ui

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/colorprofile"

	"singbox-watchdog/internal/consolehost"
)

const utf8CodePage uint32 = 65001

// TerminalDiagnostics records the console state we rely on for Unicode TUI
// output. Windows can launch the same binary under different console hosts and
// code pages, so production keeps this as an explicit input to spinner choice.
type TerminalDiagnostics struct {
	Prepared bool

	InputCPBefore  uint32
	InputCPAfter   uint32
	OutputCPBefore uint32
	OutputCPAfter  uint32

	SetInputErr  string
	SetOutputErr string

	StdoutVTBefore uint32
	StdoutVTAfter  uint32
	StderrVTBefore uint32
	StderrVTAfter  uint32
	SetStdoutVTErr string
	SetStderrVTErr string

	FontBefore string
	FontAfter  string
	SetFontErr string
	// RampGlyphsMissing lists the sparkline 1/8 ramp glyphs that FontAfter
	// lacks (GDI probe). Classic conhost has no font fallback and draws them
	// as boxes — Consolas: "▁▂▃▅▆▇". Empty when unknown or complete.
	RampGlyphsMissing string

	// Console is the host measured from the console itself; WTSession alone
	// can be inherited by a conhost window (see consolehost).
	Console     consolehost.Kind
	WTSession   string
	Term        string
	TermProgram string
	ConEmuANSI  string
	ANSICON     string

	TUIHostMode       string
	TUIHostActive     string
	TUIHostReason     string
	TUIHostRelaunched string

	// ColorProfile is the profile bubbletea will render with (same detector,
	// same stdout + environment). Monochrome is true for Ascii/NoTTY — the
	// black-and-white TUI (NO_COLOR, TERM=dumb); the sparkline uses its shade
	// ramp there (owner's choice, see sparklineRamp).
	ColorProfile string
	Monochrome   bool
}

// InWindowsTerminal reports whether Windows Terminal renders the output:
// WT_SESSION set and the console is not a classic conhost window.
func (d TerminalDiagnostics) InWindowsTerminal() bool {
	return consolehost.InWindowsTerminal(d.WTSession, d.Console)
}

var currentTerminalDiagnostics TerminalDiagnostics

// PrepareTerminalForTUI performs best-effort console initialization and stores
// the result for production UI choices and diagnostics.
func PrepareTerminalForTUI() TerminalDiagnostics {
	diag := prepareTerminalForTUI()
	diag.Prepared = true
	diag.WTSession = os.Getenv("WT_SESSION")
	diag.Term = os.Getenv("TERM")
	diag.TermProgram = os.Getenv("TERM_PROGRAM")
	diag.ConEmuANSI = os.Getenv("ConEmuANSI")
	diag.ANSICON = os.Getenv("ANSICON")
	diag.TUIHostMode = os.Getenv("WATCHDOG_TUI_HOST")
	diag.TUIHostActive = os.Getenv("WATCHDOG_TUI_HOST_ACTIVE")
	diag.TUIHostReason = os.Getenv("WATCHDOG_TUI_HOST_REASON")
	diag.TUIHostRelaunched = os.Getenv("WATCHDOG_TUI_HOST_RELAUNCHED")
	profile := colorprofile.Detect(os.Stdout, os.Environ())
	diag.ColorProfile = profile.String()
	diag.Monochrome = profile <= colorprofile.ASCII
	currentTerminalDiagnostics = diag
	return diag
}

func EnsureTerminalForTUI() TerminalDiagnostics {
	if currentTerminalDiagnostics.Prepared {
		return currentTerminalDiagnostics
	}
	return PrepareTerminalForTUI()
}

func CurrentTerminalDiagnostics() TerminalDiagnostics {
	return currentTerminalDiagnostics
}

func (d TerminalDiagnostics) UnicodeOutputOK() bool {
	if !d.Prepared {
		return true
	}
	if d.SetOutputErr != "" || d.OutputCPAfter != utf8CodePage {
		return false
	}
	if d.SetStdoutVTErr != "" {
		return false
	}
	if !d.InWindowsTerminal() && d.SetFontErr != "" {
		return false
	}
	return true
}

func (d TerminalDiagnostics) SummaryLines() []string {
	mode := selectedSpinnerLabel(spinnerEnvValue(), d)
	utf8 := "ok"
	if !d.UnicodeOutputOK() {
		utf8 = "not available"
	}
	lines := []string{
		"production probe (hidden) | spinner " + mode,
		fmt.Sprintf("host mode=%s active=%s relaunched=%s reason=%s",
			envValue(d.TUIHostMode), envValue(d.TUIHostActive), envValue(d.TUIHostRelaunched), envValue(d.TUIHostReason)),
		fmt.Sprintf("console cp input %d -> %d | output %d -> %d | utf8 output %s",
			d.InputCPBefore, d.InputCPAfter, d.OutputCPBefore, d.OutputCPAfter, utf8),
		fmt.Sprintf("vt stdout %d -> %d | stderr %d -> %d",
			d.StdoutVTBefore, d.StdoutVTAfter, d.StderrVTBefore, d.StderrVTAfter),
		fmt.Sprintf("font %s -> %s", envValue(d.FontBefore), envValue(d.FontAfter)),
		fmt.Sprintf("env WT_SESSION=%s TERM=%s TERM_PROGRAM=%s ConEmuANSI=%s ANSICON=%s",
			envValue(d.WTSession), envValue(d.Term), envValue(d.TermProgram), envValue(d.ConEmuANSI), envValue(d.ANSICON)),
		fmt.Sprintf("color profile %s | monochrome %t | console %s | font lacks %s",
			envValue(d.ColorProfile), d.Monochrome, d.Console, envValue(d.RampGlyphsMissing)),
	}
	if d.SetInputErr != "" || d.SetOutputErr != "" || d.SetStdoutVTErr != "" || d.SetStderrVTErr != "" || d.SetFontErr != "" {
		lines = append(lines,
			"console setup errors: input="+envValue(d.SetInputErr)+
				" output="+envValue(d.SetOutputErr)+
				" stdoutVT="+envValue(d.SetStdoutVTErr)+
				" stderrVT="+envValue(d.SetStderrVTErr)+
				" font="+envValue(d.SetFontErr))
	}
	return lines
}

func envValue(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
