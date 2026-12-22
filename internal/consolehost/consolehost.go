// Package consolehost tells which console host draws this process's output,
// from the console itself rather than from inherited environment variables.
//
// WT_SESSION alone does not prove Windows Terminal: every child inherits it,
// including a process that Start-Process opened in its own classic conhost
// window from a Windows Terminal shell. 2026-11-17: a pilot launched that way
// believed it was in Windows Terminal, skipped the relaunch and the console
// font setup, and drew its sparkline in the conhost default font as
// missing-glyph boxes.
package consolehost

// Kind classifies the console attached to the process.
type Kind int

const (
	// Unknown: no console, a hidden conhost, or not Windows.
	Unknown Kind = iota
	// ClassicWindow: a visible conhost window (GetConsoleWindow class
	// "ConsoleWindowClass"). The process owns its look: font, size, title.
	ClassicWindow
	// PseudoConsole: ConPTY (Windows Terminal, VS Code, ...). The console
	// window is the hidden "PseudoConsoleWindow"; the host renders.
	PseudoConsole
)

func (k Kind) String() string {
	switch k {
	case ClassicWindow:
		return "conhost"
	case PseudoConsole:
		return "pseudoconsole"
	default:
		return "unknown"
	}
}

// InWindowsTerminal reports whether output is rendered by Windows Terminal:
// WT_SESSION is set and the console is not a classic conhost window. Unknown
// keeps trusting WT_SESSION, so a failed probe never changes the old behaviour.
func InWindowsTerminal(wtSession string, k Kind) bool {
	return wtSession != "" && k != ClassicWindow
}
