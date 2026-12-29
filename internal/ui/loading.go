package ui

import (
	"fmt"
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"
)

type loaderPhase int

const (
	loaderPhaseRunning loaderPhase = iota
	loaderPhaseStartup
	loaderPhaseShutdown
	loaderPhaseFirstStartInit
)

// renderLoaderScreenWithProgress renders the loader card and (optionally) a
// single-line live progress message inside it. progress is the most recent
// user-relevant log line; pass "" to skip the row entirely.
func renderLoaderScreenWithProgress(width, height int, phase loaderPhase, spin, profile string, alerts []StartupAlert, progress string) string {
	if width <= 0 {
		width = defaultWidth
	}
	if height <= 0 {
		height = defaultHeight
	}
	cardW := minInt(96, maxInt(44, width-8))
	card := renderLoaderCard(cardW, phase, spin, profile, progress)
	if len(alerts) > 0 {
		card = lipgloss.JoinVertical(lipgloss.Left,
			card,
			"",
			renderStartupAlertsBlock(alerts, cardW),
		)
	}
	return fitFrameToWindow(centerBlock(card, width, height), width, height)
}

func renderLoaderCard(width int, phase loaderPhase, spin, profile, progress string) string {
	if strings.TrimSpace(spin) == "" {
		spin = "..."
	}
	title, primary, secondary, border := loaderCopy(phase)
	accent := loaderAccentStyle(phase)
	phaseLabel := strings.ToUpper(title)
	status := accent.Render(spin+" "+phaseLabel) + "  " + statusTitleStyle.Render(primary)
	lines := []string{
		renderCenteredArt(engineLoaderPlaneArt(spin), maxInt(1, width-4), stStyleOK),
		"",
		status,
		dimStyle.Render(secondary),
	}
	if profile != "" {
		lines = append(lines, "", dimStyle.Render("active profile: ")+accent.Render(profile))
	}
	if line := formatLoaderProgressLine(progress, width); line != "" {
		lines = append(lines, "", line)
	}
	return boxed(" "+title+" ", strings.Join(lines, "\n"), border, width)
}

// formatLoaderProgressLine sanitizes and trims the live progress message into
// a single dim line that fits inside a card of cardWidth. Empty/blank inputs
// produce "" so callers can skip the row.
func formatLoaderProgressLine(progress string, cardWidth int) string {
	clean := sanitizeProgressMsg(progress)
	if clean == "" {
		return ""
	}
	innerW := maxInt(8, cardWidth-4)
	prefix := "> "
	avail := maxInt(4, innerW-len(prefix))
	return dimStyle.Render(prefix + truncateTail(clean, avail))
}

// sanitizeProgressMsg collapses whitespace and strips control bytes so a
// multi-line log entry renders as one line. Empty after sanitization → "".
func sanitizeProgressMsg(msg string) string {
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(msg))
	prevSpace := false
	for _, r := range msg {
		if r == '\n' || r == '\r' || r == '\t' {
			r = ' '
		}
		if r < 0x20 {
			continue
		}
		if r == ' ' {
			if prevSpace {
				continue
			}
			prevSpace = true
		} else {
			prevSpace = false
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

func loaderCopy(phase loaderPhase) (title, primary, secondary string, border color.Color) {
	if phase == loaderPhaseFirstStartInit {
		return "First start config initialization",
			"Detecting VPN clients, please wait...",
			"Scanning known adapters, local proxy ports, and installed binaries before the dashboard opens.",
			borderWarn
	}
	if phase == loaderPhaseShutdown {
		return "Shutdown",
			"Shutting down sing-box, please wait...",
			"Stopping the routing owner first, then closing underlay clients cleanly.",
			borderShutdown
	}
	return "Startup",
		"Starting sing-box, please wait...",
		"Preparing the single routing owner before the dashboard opens.",
		borderOK
}

func renderCenteredArt(lines []string, width int, style lipgloss.Style) string {
	lineStyle := lipgloss.NewStyle().Width(width).Align(lipgloss.Center)
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		out = append(out, lineStyle.Render(style.Render(line)))
	}
	return strings.Join(out, "\n")
}

func engineLoaderPlaneArt(spin string) []string {
	return []string{
		`                       __|__ `,
		fmt.Sprintf(`              ----%s--(_)--%s----`, spin, spin),
		`                  VPN PILOT`,
	}
}

func loaderAccentStyle(phase loaderPhase) lipgloss.Style {
	if phase == loaderPhaseShutdown {
		return stStyleShutdown
	}
	return stStyleOK
}

func centerBlock(block string, width, height int) string {
	lines := strings.Split(block, "\n")
	top := maxInt(0, (height-len(lines))/2)
	out := make([]string, 0, top+len(lines))
	blank := strings.Repeat(" ", width)
	for i := 0; i < top; i++ {
		out = append(out, blank)
	}
	lineStyle := lipgloss.NewStyle().Width(width).Align(lipgloss.Center)
	for _, line := range lines {
		out = append(out, lineStyle.Render(line))
	}
	return strings.Join(out, "\n")
}
