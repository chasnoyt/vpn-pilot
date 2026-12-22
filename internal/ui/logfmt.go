package ui

import (
	"regexp"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"singbox-watchdog/internal/events"
)

// singboxTimeRe matches a leading ISO-ish timestamp as emitted by sing-box and
// many Go binaries: "2026-04-22 15:04:10", "2026-04-22T15:04:10Z",
// "2026/04/22 15:04:10.123 +0300", and sing-box's own "+0300 2026-04-22
// 15:04:10 …" where the timezone is printed BEFORE the date. Anchored on
// "^\s*" so a date embedded mid-message ("installed at 2026-04-22 ...") is
// left alone.
var singboxTimeRe = regexp.MustCompile(`^\s*([+\-]\d{2}:?\d{2}\s+)?\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(\s*[+\-]\d{2}:?\d{2}|Z)?\s+`)

// shortTimeRe matches a bare "HH:MM:SS" at the start of the message — some
// tools prefix just time without date.
var shortTimeRe = regexp.MustCompile(`^\s*\d{2}:\d{2}:\d{2}(\.\d+)?\s+`)

// singBoxLevelRe matches sing-box's own stdout prefix, for example
// "INFO[0019]". The TUI already has LVL and SRC columns, so keeping this in
// MESSAGE wastes space and makes Windows terminals more likely to wrap rows.
var singBoxLevelRe = regexp.MustCompile(`^\s*(TRACE|DEBUG|INFO|WARN|ERROR|FATAL)\[\d+\]\s+`)

// singBoxElapsedRe matches the noisy monotonic-time bracket that often follows
// sing-box's level prefix: "[1529799307 0ms]".
var singBoxElapsedRe = regexp.MustCompile(`^\s*\[[0-9]+(\s+[0-9]+(ns|us|µs|ms|s|m|h))?\]\s+`)
var ansiSGRRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// stripLeadingTime removes a timestamp prefix from a log message so the TUI
// doesn't show two times side by side (one from LogEntry.At, one baked in by
// the producing process). Safe to call on any string — returns input
// unchanged when no pattern matches. The rewrite is display-only; the JSON
// log file keeps the original message.
func stripLeadingTime(msg string) string {
	if m := singboxTimeRe.FindString(msg); m != "" {
		return msg[len(m):]
	}
	if m := shortTimeRe.FindString(msg); m != "" {
		return msg[len(m):]
	}
	return msg
}

func stripSingBoxRuntimePrefix(msg string) string {
	msg = ansiSGRRe.ReplaceAllString(msg, "")
	if m := singBoxLevelRe.FindString(msg); m != "" {
		msg = msg[len(m):]
	}
	if m := singBoxElapsedRe.FindString(msg); m != "" {
		msg = msg[len(m):]
	}
	return msg
}

// shortLevel — 5-char level tag for the LVL column.
func shortLevel(l events.Level) string {
	switch l {
	case events.LvlError:
		return "ERROR"
	case events.LvlWarn:
		return "WARN "
	case events.LvlInfo:
		return "INFO "
	case events.LvlDebug:
		return "DEBUG"
	}
	return "?    "
}

// shortSource — 8-char source tag for the SRC column.
func shortSource(s events.Source) string {
	switch s {
	case events.SrcSingBox:
		return "singbox "
	case events.SrcSupervisor:
		return "sup     "
	case events.SrcActivator:
		return "activ   "
	case events.SrcUI:
		return "ui      "
	}
	return "?       "
}

// lvlStyle picks the lipgloss style for a level.
func lvlStyle(l events.Level) lipgloss.Style {
	switch l {
	case events.LvlError:
		return lvlErrStyle
	case events.LvlWarn:
		return lvlWarnStyle
	case events.LvlInfo:
		return lvlInfoStyle
	}
	return lvlDbgStyle
}

func srcStyle(s events.Source) lipgloss.Style {
	switch s {
	case events.SrcSingBox:
		return srcSingBoxStyle
	case events.SrcSupervisor:
		return srcSupStyle
	case events.SrcActivator:
		return srcActStyle
	case events.SrcUI:
		return srcUIStyle
	}
	return dimStyle
}

// truncateMiddle cuts s so that its visible width fits into width, replacing
// the middle with "…" when needed. The cut is ANSI-aware so styled client
// names and non-ASCII adapter labels stay cell-aligned after terminal resize.
func truncateMiddle(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if ansi.StringWidth(s) <= width {
		return padRight(s, width)
	}
	if width <= 1 {
		return "…"
	}
	keep := width - ansi.StringWidth("…")
	left := keep / 2
	right := keep - left
	sw := ansi.StringWidth(s)
	return ansi.Cut(s, 0, left) + "…" + ansi.Cut(s, sw-right, sw)
}

// padRight pads s with spaces to at least width visible cells.
func padRight(s string, width int) string {
	w := ansi.StringWidth(s)
	if w >= width {
		return s
	}
	return s + strings.Repeat(" ", width-w)
}
