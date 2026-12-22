package ui

import (
	"fmt"
	"strings"

	"singbox-watchdog/internal/events"
)

// cfgLevel* are the finding-severity constants the UI compares against. They
// are aliases of events.Severity so the whole UI severity path is one type
// (avoids the doctor import cycle: doctor can't import ui, so ui mirrors the
// scale via events.Severity instead).
const (
	cfgLevelInfo  = events.SevInfo
	cfgLevelWarn  = events.SevWarn
	cfgLevelError = events.SevError
)

// visibleFindings returns the subset of config findings that warrants panel
// real-estate — we skip INFO by default (they're logged, and the panel is
// for things the user might want to act on).
func (m model) visibleFindings() []events.ConfigFinding {
	m.ensureRuntimeState()
	if m.derived.visibleFindingsOK {
		return append([]events.ConfigFinding(nil), m.derived.visibleFindings...)
	}
	if len(m.configFindings) == 0 {
		m.derived.visibleFindings = nil
		m.derived.visibleFindingsOK = true
		return nil
	}
	out := make([]events.ConfigFinding, 0, len(m.configFindings))
	for _, f := range m.configFindings {
		if f.Level >= cfgLevelWarn {
			out = append(out, f)
		}
	}
	m.derived.visibleFindings = append([]events.ConfigFinding(nil), out...)
	m.derived.visibleFindingsOK = true
	return out
}

func (m model) visibleProbeFindings() []events.ConfigFinding {
	m.ensureRuntimeState()
	if m.derived.visibleProbeFindingsOK {
		return append([]events.ConfigFinding(nil), m.derived.visibleProbeFindings...)
	}
	if len(m.probeFindings) == 0 {
		m.derived.visibleProbeFindings = nil
		m.derived.visibleProbeFindingsOK = true
		return nil
	}
	out := make([]events.ConfigFinding, 0, len(m.probeFindings))
	for _, f := range m.probeFindings {
		if f.Level >= cfgLevelWarn {
			out = append(out, f)
		}
	}
	m.derived.visibleProbeFindings = append([]events.ConfigFinding(nil), out...)
	m.derived.visibleProbeFindingsOK = true
	return out
}

// renderConfigChecksBox renders the Config checks panel. Callers must check
// visibleFindings() first — this renders unconditionally and expects a
// non-empty slice. Border colour: yellow for WARN-only, red if any ERROR.
func (m model) renderConfigChecksBox(findings []events.ConfigFinding, width int) string {
	return m.renderFindingBox(" Config checks ", "Config checks", findings, width)
}

func (m model) renderProbeChecksBox(findings []events.ConfigFinding, width int) string {
	return m.renderFindingBox(" Probe checks ", "Probe checks", findings, width)
}

func (m model) renderStartupAlerts(width int) string {
	return renderStartupAlertsBlock(m.startupAlerts, width)
}

func renderStartupAlertsBlock(alerts []StartupAlert, width int) string {
	var b strings.Builder
	hasError := false
	for _, alert := range alerts {
		if alert.Error {
			hasError = true
		}
		tag, style := "!", lvlWarnStyle
		if alert.Error {
			tag, style = "✗", lvlErrStyle
		}
		b.WriteString(style.Render(tag+" "+alert.Title) + "\n")
		for _, line := range alert.Lines {
			b.WriteString("  " + line + "\n")
		}
	}
	body := strings.TrimRight(b.String(), "\n")
	if width < 60 {
		return "Startup attention\n" + body
	}
	border := borderWarn
	if hasError {
		border = borderErr
	}
	return boxed(" Startup attention ", body, border, width)
}

func (m model) renderFindingBox(title, narrowTitle string, findings []events.ConfigFinding, width int) string {
	hasError := false
	for _, f := range findings {
		if f.Level >= cfgLevelError {
			hasError = true
			break
		}
	}
	color := borderWarn
	if hasError {
		color = borderErr
	}

	var b strings.Builder
	for _, f := range findings {
		tag, style := cfgFindingStyle(f.Level)
		line := fmt.Sprintf("%s %s %s",
			style.Render(tag),
			style.Render(findingTarget(f)+":"),
			f.Message)
		b.WriteString(line + "\n")
		if f.Suggestion != "" {
			b.WriteString(dimStyle.Render("   ↳ "+f.Suggestion) + "\n")
		}
	}
	body := strings.TrimRight(b.String(), "\n")
	if width < 60 {
		return narrowTitle + "\n" + body
	}
	return boxed(title, body, color, width)
}

// cfgFindingStyle picks a label + lipgloss style pair matching the level.
// Mirrors the Actions panel's prefix vocabulary ("!" = warn, "✗" = error)
// so the two panels feel like one.
func cfgFindingStyle(level events.Severity) (string, lipglossStyle) {
	switch level {
	case cfgLevelError:
		return "✗", lvlErrStyle
	case cfgLevelWarn:
		return "!", lvlWarnStyle
	default:
		return "·", dimStyle
	}
}

// findingTarget returns a compact prefix that reads well in the panel —
// "[client]" when the finding is per-client, otherwise the Field name.
func findingTarget(f events.ConfigFinding) string {
	if f.Client != "" {
		return "[" + f.Client + "] " + f.Field
	}
	return f.Field
}

// lipglossStyle is a local type alias for the subset of lipgloss.Style used
// by cfgFindingStyle — lets us swap styles without exposing lipgloss types
// in the function signature. The concrete type is lipgloss.Style; Go's
// structural typing would complain without this alias since we pass it
// around as a method receiver on .Render().
type lipglossStyle = interface{ Render(...string) string }
