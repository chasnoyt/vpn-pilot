package ui

import (
	"hash/fnv"
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"

	"singbox-watchdog/internal/config"
)

// Centralised palette. Everything in the UI imports from here so a theme
// tweak is one edit instead of grepping every renderer.
var (
	// Top-level semantic colours (used for dots, labels, border highlights).
	colOK       = lipgloss.Color("#3FE878")
	colWarn     = lipgloss.Color("#FFD84A")
	colErr      = lipgloss.Color("#FF5F6D")
	colShutdown = lipgloss.Magenta
	colDim      = lipgloss.Color("#9BA3AF")
	colAccent   = lipgloss.Color("#2D6CDF") // active tab / strongest focus
	colCardBg   = lipgloss.Color("#101820")
	colFocusBg  = lipgloss.Color("#173B5F")
	colStatusBg = lipgloss.Color("#172635")

	// Border colours per panel state.
	borderOK       = lipgloss.Color("#36B86D")
	borderWarn     = lipgloss.Color("#E0B43A")
	borderErr      = lipgloss.Color("#D24B5C")
	borderShutdown = lipgloss.Magenta
	borderDim      = lipgloss.Color("#525A66")

	// Log line — level colours.
	lvlErrStyle  = lipgloss.NewStyle().Foreground(colErr).Bold(true)
	lvlWarnStyle = lipgloss.NewStyle().Foreground(colWarn)
	lvlInfoStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#9FC8E8"))
	lvlDbgStyle  = lipgloss.NewStyle().Foreground(colDim)

	// Log line — source colours (tags in the SRC column).
	srcSingBoxStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#7DB8FF"))
	srcSupStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#B99CFF"))
	srcActStyle     = lipgloss.NewStyle().Foreground(lipgloss.Color("#88E088"))
	srcUIStyle      = lipgloss.NewStyle().Foreground(colDim)

	// Reused state styles.
	stStyleOK       = lipgloss.NewStyle().Foreground(colOK).Bold(true)
	stStyleWarn     = lipgloss.NewStyle().Foreground(colWarn).Bold(true)
	stStyleErr      = lipgloss.NewStyle().Foreground(colErr).Bold(true)
	stStyleShutdown = lipgloss.NewStyle().Foreground(colShutdown).Bold(true)
	dimStyle        = lipgloss.NewStyle().Foreground(colDim)
	buildMetaStyle  = lipgloss.NewStyle().Foreground(lipgloss.BrightBlack)

	// Muted state styles — the same status semantics at background prominence.
	// Used for rows pilot observes but does not manage (System VPN clients:
	// unmanaged), so "running/present" stays readable at a glance without the
	// foreground brightness reserved for pilot-managed state. No Bold: weight
	// is part of the prominence budget.
	stStyleOKMuted   = lipgloss.NewStyle().Foreground(lipgloss.Color("#2E9455"))
	stStyleWarnMuted = lipgloss.NewStyle().Foreground(lipgloss.Color("#9C8A3A"))
	stStyleErrMuted  = lipgloss.NewStyle().Foreground(lipgloss.Color("#9C4A54"))
	lvlInfoMuted     = lipgloss.NewStyle().Foreground(lipgloss.Color("#5F7D96"))

	// Table header (clients / logs shapes).
	headerStyle      = lipgloss.NewStyle().Foreground(colDim).Bold(true)
	statusTitleStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#C8D7EA")).Bold(true)

	// Client column — name highlight.
	clientColStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#F0A8FF")).Bold(true)

	// Focused row background (applied only when popup is closed).
	focusStyle = lipgloss.NewStyle().Background(colFocusBg)

	// Popup title/selected highlight.
	popupSelectedStyle = lipgloss.NewStyle().Background(colAccent).Bold(true)
)

func clientNameStyle(colorName string) lipgloss.Style {
	if c, ok := clientColor(colorName); ok {
		return lipgloss.NewStyle().Foreground(c).Bold(true)
	}
	return clientColStyle
}

func clientBorderColor(colorName, seed string) color.Color {
	if c, ok := clientColor(colorName); ok {
		return c
	}
	return fallbackClientColor(seed)
}

func fallbackClientColor(seed string) color.Color {
	palette := []color.Color{
		lipgloss.Color("#66AAFF"),
		lipgloss.Color("#FF9F43"),
		lipgloss.Color("#AA88FF"),
		lipgloss.Color("#5FD7FF"),
		lipgloss.Color("#E0A0E0"),
		lipgloss.Color("#33CC66"),
		lipgloss.Color("#FFCC33"),
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.TrimSpace(seed)))
	return palette[int(h.Sum32())%len(palette)]
}

func clientColor(colorName string) (color.Color, bool) {
	switch config.NormalizeClientColor(colorName) {
	case config.ClientColorBlack:
		return lipgloss.Black, true
	case config.ClientColorRed:
		return lipgloss.Red, true
	case config.ClientColorGreen:
		return lipgloss.Green, true
	case config.ClientColorYellow:
		return lipgloss.Yellow, true
	case config.ClientColorBlue:
		return lipgloss.Blue, true
	case config.ClientColorMagenta:
		return lipgloss.Magenta, true
	case config.ClientColorCyan:
		return lipgloss.Cyan, true
	case config.ClientColorWhite:
		return lipgloss.White, true
	case config.ClientColorBrightBlack:
		return lipgloss.BrightBlack, true
	case config.ClientColorBrightRed:
		return lipgloss.BrightRed, true
	case config.ClientColorBrightGreen:
		return lipgloss.BrightGreen, true
	case config.ClientColorBrightYellow:
		return lipgloss.BrightYellow, true
	case config.ClientColorBrightBlue:
		return lipgloss.BrightBlue, true
	case config.ClientColorBrightMagenta:
		return lipgloss.BrightMagenta, true
	case config.ClientColorBrightCyan:
		return lipgloss.BrightCyan, true
	case config.ClientColorBrightWhite:
		return lipgloss.BrightWhite, true
	}
	if strings.TrimSpace(colorName) == "" {
		return nil, false
	}
	return nil, false
}
