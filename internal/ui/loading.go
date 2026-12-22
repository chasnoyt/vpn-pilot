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

type loaderVariant int

const (
	loaderVariantCalm loaderVariant = iota
	loaderVariantChecklist
	loaderVariantCompact
	loaderVariantPlane
	loaderVariantPlaneWide
	loaderVariantPlaneEngines
	loaderVariantCount
)

func renderLoaderScreen(width, height int, variant loaderVariant, phase loaderPhase, spin, profile string) string {
	return renderLoaderScreenWithAlerts(width, height, variant, phase, spin, profile, nil)
}

func chooseLoaderVariant(phase loaderPhase) loaderVariant {
	switch phase {
	case loaderPhaseStartup, loaderPhaseShutdown, loaderPhaseFirstStartInit:
		return loaderVariantPlaneEngines
	default:
		return loaderVariantPlaneEngines
	}
}

func renderLoaderScreenWithAlerts(width, height int, variant loaderVariant, phase loaderPhase, spin, profile string, alerts []StartupAlert) string {
	return renderLoaderScreenWithProgress(width, height, variant, phase, spin, profile, alerts, "")
}

// renderLoaderScreenWithProgress renders the loader card and (optionally) a
// single-line live progress message inside it. progress is the most recent
// user-relevant log line; pass "" to skip the row entirely.
func renderLoaderScreenWithProgress(width, height int, variant loaderVariant, phase loaderPhase, spin, profile string, alerts []StartupAlert, progress string) string {
	if width <= 0 {
		width = defaultWidth
	}
	if height <= 0 {
		height = defaultHeight
	}
	cardW := loaderCardWidth(width, variant)
	card := renderLoaderCardWithProgress(cardW, variant, phase, spin, profile, progress)
	if len(alerts) > 0 {
		card = lipgloss.JoinVertical(lipgloss.Left,
			card,
			"",
			renderStartupAlertsBlock(alerts, cardW),
		)
	}
	return fitFrameToWindow(centerBlock(card, width, height), width, height)
}

func loaderCardWidth(screenWidth int, variant loaderVariant) int {
	if loaderVariantUsesPlane(variant) {
		return minInt(96, maxInt(44, screenWidth-8))
	}
	return minInt(76, maxInt(32, screenWidth-8))
}

func renderLoaderCard(width int, variant loaderVariant, phase loaderPhase, spin, profile string) string {
	return renderLoaderCardWithProgress(width, variant, phase, spin, profile, "")
}

func renderLoaderCardWithProgress(width int, variant loaderVariant, phase loaderPhase, spin, profile, progress string) string {
	if strings.TrimSpace(spin) == "" {
		spin = "..."
	}
	switch variant {
	case loaderVariantChecklist:
		return renderChecklistLoader(width, phase, spin, profile)
	case loaderVariantCompact:
		return renderCompactLoader(width, phase, spin, profile)
	case loaderVariantPlane, loaderVariantPlaneWide, loaderVariantPlaneEngines:
		return renderPlaneLoader(width, variant, phase, spin, profile, progress)
	default:
		return renderCalmLoader(width, phase, spin, profile)
	}
}

func renderCalmLoader(width int, phase loaderPhase, spin, profile string) string {
	title, primary, secondary, border := loaderCopy(phase)
	accent := loaderAccentStyle(phase)
	lines := []string{
		statusTitleStyle.Render(spin + " " + primary),
		dimStyle.Render(secondary),
	}
	if profile != "" {
		lines = append(lines, "", dimStyle.Render("profile ")+accent.Render(profile))
	}
	return boxed(" "+title+" ", strings.Join(lines, "\n"), border, width)
}

func renderChecklistLoader(width int, phase loaderPhase, spin, profile string) string {
	title, primary, secondary, border := loaderCopy(phase)
	accent := loaderAccentStyle(phase)
	steps := startupLoaderSteps()
	if phase == loaderPhaseShutdown {
		steps = shutdownLoaderSteps()
	} else if phase == loaderPhaseFirstStartInit {
		steps = firstStartInitLoaderSteps()
	}
	lines := []string{
		statusTitleStyle.Render(primary),
		dimStyle.Render(secondary),
		"",
	}
	for i, step := range steps {
		mark := accent.Render("*")
		text := dimStyle.Render(step)
		if i == len(steps)-1 {
			mark = stStyleWarn.Render(spin)
			text = stStyleWarn.Render(step)
		}
		lines = append(lines, fmt.Sprintf("%s %s", mark, text))
	}
	if profile != "" {
		lines = append(lines, "", dimStyle.Render("active profile: ")+accent.Render(profile))
	}
	return boxed(" "+title+" ", strings.Join(lines, "\n"), border, width)
}

func renderCompactLoader(width int, phase loaderPhase, spin, profile string) string {
	title, primary, secondary, _ := loaderCopy(phase)
	accent := loaderAccentStyle(phase)
	status := accent.Render(spin+" "+strings.ToUpper(title)) + "  " + statusTitleStyle.Render(primary)
	if profile != "" {
		status += "  " + dimStyle.Render("profile ") + accent.Render(profile)
	}
	lines := []string{
		status,
		dimStyle.Render(secondary),
		renderLoaderRail(width, accent),
	}
	return boxed("", strings.Join(lines, "\n"), loaderAccentBorder(phase), width)
}

func renderPlaneLoader(width int, variant loaderVariant, phase loaderPhase, spin, profile, progress string) string {
	title, primary, secondary, border := loaderCopy(phase)
	accent := loaderAccentStyle(phase)
	phaseLabel := strings.ToUpper(title)
	status := accent.Render(spin+" "+phaseLabel) + "  " + statusTitleStyle.Render(primary)
	lines := []string{
		renderPlaneArt(width, variant, spin),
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

func renderPlaneArt(width int, variant loaderVariant, spin string) string {
	innerW := maxInt(1, width-4)
	if variant == loaderVariantPlaneWide && innerW >= 82 {
		return renderCenteredArt(longPlaneArt(), innerW, stStyleOK)
	}
	if variant == loaderVariantPlaneEngines {
		return renderCenteredArt(engineLoaderPlaneArt(spin), innerW, stStyleOK)
	}
	return renderCenteredArt(shortPlaneArt(), innerW, stStyleOK)
}

func renderCenteredArt(lines []string, width int, style lipgloss.Style) string {
	lineStyle := lipgloss.NewStyle().Width(width).Align(lipgloss.Center)
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		out = append(out, lineStyle.Render(style.Render(line)))
	}
	return strings.Join(out, "\n")
}

func shortPlaneArt() []string {
	return []string{
		`                       __|__ `,
		`              ----o--(_)--o----`,
		`                  VPN PILOT`,
	}
}

func engineLoaderPlaneArt(spin string) []string {
	return []string{
		`                       __|__ `,
		fmt.Sprintf(`              ----%s--(_)--%s----`, spin, spin),
		`                  VPN PILOT`,
	}
}

func longPlaneArt() []string {
	return []string{
		`                                                      |       | `,
		`                                                     !  /~\  ! `,
		`                                                ___!_/ + \_!___ `,
		`                      x-==x=~~x~~~~(_/~/-\~\_)~~~~x~~=x==-x`,
		`                                                    ~~ X ~~`,
		`                                                 VPN  PILOT`,
	}
}

func loaderVariantUsesPlane(variant loaderVariant) bool {
	return variant == loaderVariantPlane ||
		variant == loaderVariantPlaneWide ||
		variant == loaderVariantPlaneEngines
}

func startupLoaderSteps() []string {
	return []string{
		"config policy is ready",
		"TUN cleanup has been checked",
		"sing-box process is starting",
		"waiting for the first routing signal",
	}
}

func firstStartInitLoaderSteps() []string {
	return []string{
		"config.yaml has no clients",
		"known VPN adapters are being scanned",
		"local proxy ports and binaries are being scanned",
		"writing the initial auto-mode policy",
	}
}

func shutdownLoaderSteps() []string {
	return []string{
		"shutdown command accepted",
		"sing-box is receiving a graceful stop",
		"waiting for TUN teardown",
		"closing underlay clients",
	}
}

func loaderAccentStyle(phase loaderPhase) lipgloss.Style {
	if phase == loaderPhaseShutdown {
		return stStyleShutdown
	}
	return stStyleOK
}

func loaderAccentBorder(phase loaderPhase) color.Color {
	if phase == loaderPhaseShutdown {
		return borderShutdown
	}
	return borderOK
}

func renderLoaderRail(width int, accent lipgloss.Style) string {
	railW := maxInt(10, minInt(42, width-8))
	activeW := maxInt(1, railW/3)
	return dimStyle.Render(strings.Repeat("-", railW/3)) +
		accent.Render(strings.Repeat("-", activeW)) +
		dimStyle.Render(strings.Repeat("-", railW-railW/3-activeW))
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
