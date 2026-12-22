package ui

import (
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"
)

// boxed draws `body` inside a frame of fixed outer width. A title label is
// written into the top border when non-empty. Unicode rounded borders are used
// by default; ASCII fallback uses +---+ / | when the terminal cannot render
// Unicode glyphs.
//
// Width semantics: `width` is the full outer width of the box (border glyphs
// included). Inner content width is width-4 — one border glyph and one space
// of padding on each side. When width <= 6 the body is returned unboxed so
// ultra-narrow terminals don't produce visually broken frames.
func boxed(title, body string, border color.Color, width int) string {
	if width <= 6 {
		return body
	}
	innerW := width - 4
	borderStyle := lipgloss.NewStyle().Foreground(border)
	chars := borderGlyphsForTerminal()

	var top strings.Builder
	top.WriteString(borderStyle.Render(chars.topLeft))
	if title != "" {
		label := chars.horizontal + chars.horizontal + " " + title + " "
		top.WriteString(borderStyle.Render(label))
		remaining := innerW + 2 - lipgloss.Width(label)
		if remaining > 0 {
			top.WriteString(borderStyle.Render(strings.Repeat(chars.horizontal, remaining)))
		}
	} else {
		top.WriteString(borderStyle.Render(strings.Repeat(chars.horizontal, innerW+2)))
	}
	top.WriteString(borderStyle.Render(chars.topRight))

	// Body lines padded to innerW.
	var mid strings.Builder
	for _, line := range strings.Split(body, "\n") {
		mid.WriteString(borderStyle.Render(chars.vertical) + " ")
		lineW := ansi.StringWidth(line)
		if lineW > innerW {
			line = clampVisibleWidth(line, innerW)
			lineW = ansi.StringWidth(line)
		}
		mid.WriteString(line)
		if pad := innerW - lineW; pad > 0 {
			mid.WriteString(strings.Repeat(" ", pad))
		}
		mid.WriteString(" " + borderStyle.Render(chars.vertical) + "\n")
	}

	bot := borderStyle.Render(chars.bottomLeft + strings.Repeat(chars.horizontal, innerW+2) + chars.bottomRight)

	return top.String() + "\n" + strings.TrimRight(mid.String(), "\n") + "\n" + bot
}

type borderGlyphSet struct {
	topLeft     string
	topRight    string
	bottomLeft  string
	bottomRight string
	horizontal  string
	vertical    string
}

func borderGlyphsForTerminal() borderGlyphSet {
	if shouldUseASCIIGlyphs() {
		return borderGlyphSet{
			topLeft:     "+",
			topRight:    "+",
			bottomLeft:  "+",
			bottomRight: "+",
			horizontal:  "-",
			vertical:    "|",
		}
	}
	return borderGlyphSet{
		topLeft:     "╭",
		topRight:    "╮",
		bottomLeft:  "╰",
		bottomRight: "╯",
		horizontal:  "─",
		vertical:    "│",
	}
}

var asciiGlyphFallback = strings.NewReplacer(
	"╭", "+",
	"╮", "+",
	"╰", "+",
	"╯", "+",
	"─", "-",
	"│", "|",
	"●", "o",
	"○", ".",
	"█", "#",
	"▌", "=",
	"░", "-",
	"▰", "#",
	"▱", "-",
	"✗", "x",
	"✓", "v",
	"×", "x",
	"—", "-",
	"…", "...",
	"↑", "^",
	"↓", "v",
)

// hiddenGlyphFallback strips the purely-decorative fill / ramp glyphs (block,
// shade, sparkline ramp) to plain spaces so they don't render as broken
// "missing glyph" boxes on legacy conhost. Frame corners and dashes stay as
// ASCII so panels keep their visible outline. Status check / cross glyphs
// keep their ASCII equivalent because they carry semantics, not decoration.
var hiddenGlyphFallback = strings.NewReplacer(
	"╭", "+",
	"╮", "+",
	"╰", "+",
	"╯", "+",
	"─", "-",
	"│", "|",
	// Sparkline ramp + fill / shade — pure visual noise without the right
	// font, hide rather than ASCII-substitute.
	"▁", " ",
	"▂", " ",
	"▃", " ",
	"▄", " ",
	"▅", " ",
	"▆", " ",
	"▇", " ",
	"█", " ",
	"▌", " ",
	"░", " ",
	"▰", " ",
	"▱", " ",
	"●", " ",
	"○", " ",
	// Semantic glyphs — keep an ASCII equivalent so meaning survives.
	"✗", "x",
	"✓", "v",
	"×", "x",
	"—", "-",
	"…", "...",
	"↑", "^",
	"↓", "v",
)

func terminalSafeGlyphs(s string) string {
	switch {
	case shouldHideGlyphs():
		return hiddenGlyphFallback.Replace(s)
	case shouldUseASCIIGlyphs():
		return asciiGlyphFallback.Replace(s)
	default:
		return s
	}
}

// clampVisibleWidth trims styled text to terminal cell width without breaking
// ANSI escape sequences or wide characters.
func clampVisibleWidth(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if ansi.StringWidth(s) <= width {
		return s
	}
	return ansi.Truncate(s, width, "")
}

func fitFrameToWindow(frame string, width, height int) string {
	if width <= 0 {
		return frame
	}
	lines := strings.Split(frame, "\n")
	if height > 0 && len(lines) > height {
		lines = lines[:height]
	}
	for i, line := range lines {
		line = clampVisibleWidth(line, width)
		lines[i] = padRight(line, width)
	}
	if height > 0 {
		for len(lines) < height {
			lines = append(lines, strings.Repeat(" ", width))
		}
	}
	return strings.Join(lines, "\n")
}

func renderFrameWithFooter(body, footer string, width, height int) string {
	if width <= 0 || height <= 0 {
		if footer == "" {
			return fitFrameToWindow(body, width, height)
		}
		return fitFrameToWindow(lipgloss.JoinVertical(lipgloss.Left, body, footer), width, height)
	}
	footerLines := strings.Split(footer, "\n")
	if len(footerLines) >= height {
		return fitFrameToWindow(footer, width, height)
	}
	bodyLines := strings.Split(body, "\n")
	bodyHeight := height - len(footerLines)
	if len(bodyLines) > bodyHeight {
		bodyLines = bodyLines[:bodyHeight]
	}
	for len(bodyLines) < bodyHeight {
		bodyLines = append(bodyLines, "")
	}
	lines := append(bodyLines, footerLines...)
	for i, line := range lines {
		line = clampVisibleWidth(line, width)
		lines[i] = padRight(line, width)
	}
	return strings.Join(lines, "\n")
}

func fitBlockToWidth(block string, width int) string {
	if width <= 0 {
		return ""
	}
	lines := strings.Split(block, "\n")
	for i, line := range lines {
		line = clampVisibleWidth(line, width)
		lines[i] = padRight(line, width)
	}
	return strings.Join(lines, "\n")
}

func renderTwoColumns(width, leftWidth int, left, right string) string {
	rightWidth := width - leftWidth - 2
	if leftWidth <= 0 || rightWidth <= 0 {
		return lipgloss.JoinVertical(lipgloss.Left, left, right)
	}
	return lipgloss.JoinHorizontal(lipgloss.Top,
		fitBlockToWidth(left, leftWidth),
		"  ",
		fitBlockToWidth(right, rightWidth),
	)
}
