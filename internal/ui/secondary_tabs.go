package ui

import (
	"strings"
	"time"

	"charm.land/lipgloss/v2"
)

// Keep the investigation tabs focused on their task; the full process
// counters remain on Dashboard.
func (m model) renderTabContext(width int) string {
	routing := m.routingRuntimeSummary().label
	if label, ok := m.stabilizationLabel(time.Now()); ok {
		routing = lvlWarnStyle.Render(label)
	}
	return renderDashboardStatusStacked([]statusColumn{
		{title: "PROFILE", value: valueOrDash(m.activeProfile)},
		{title: "ROUTING", value: routing},
		{title: "CLIENTS", value: m.clientSummaryLabel()},
	}, width, colStatusBg)
}

func (m model) secondaryTabPrelude(width int) []string {
	parts := []string{m.renderTabContext(width)}
	if m.flowDepth > 0 && (m.activeTab == tabRouting || m.activeTab == tabConflicts) {
		parts = append(parts, m.renderFlowBreadcrumb(width))
	}
	return parts
}

func secondarySelectedLine(selected bool, line string, width int) string {
	prefix := "  "
	if selected {
		prefix = "> "
	}
	line = padRight(prefix+truncateTail(line, maxInt(1, width-6)), maxInt(1, width-4))
	if selected {
		return focusStyle.Render(line)
	}
	return line
}

func wrapPanelText(text string, width int) string {
	return lipgloss.NewStyle().Width(maxInt(1, width-4)).Render(text)
}

// A stacked row keeps target and state readable in side-by-side panels.
// The cursor occupies the same two cells on every row, so selection does
// not shift the columns or clip the final state.
func renderPolicyRows(rows []dashboardRouteRow, focus, width int, splitDNS bool) string {
	compact := width < 90
	matchW := maxInt(12, width-6-6-22-16)
	header := "  " + padRight("#", 6) + padRight("MATCH", matchW) + padRight("TARGET", 22) + "STATE"
	if compact {
		header = "  MATCH / TARGET / STATE"
	}
	lines := []string{headerStyle.Render(header)}
	dnsHeaderDone := false
	for i, r := range rows {
		dns := splitDNS && strings.HasPrefix(r.label, "dns")
		if dns && !dnsHeaderDone {
			lines = append(lines, "", headerStyle.Render("  DNS / MATCH / SERVER"))
			dnsHeaderDone = true
		}
		if compact {
			lines = append(lines, secondarySelectedLine(i == focus, r.label+"  "+r.match, width))
			detail := "to " + r.outbound + "  |  " + r.state
			if dns {
				detail = "server " + strings.TrimPrefix(r.outbound, "dns:")
			}
			continuation := secondarySelectedLine(false, "  "+detail, width)
			if i == focus {
				continuation = focusStyle.Render(continuation)
			}
			lines = append(lines, continuation)
			continue
		}
		line := padRight(truncateTail(r.label, 5), 6) + padRight(truncateTail(r.match, matchW-1), matchW)
		if dns {
			line += strings.TrimPrefix(r.outbound, "dns:")
		} else {
			line += padRight(truncateTail(r.outbound, 21), 22) + r.state
		}
		lines = append(lines, secondarySelectedLine(i == focus, line, width))
	}
	return strings.Join(lines, "\n")
}

func (m model) renderSecondaryLegend(width int) string {
	nav := []legendItem{{"1-7", "tabs"}, {"pgup/pgdn", "scroll"}, {"b", "back"}, {"?", "help"}, {"q", "quit"}}
	var actions []legendItem
	switch m.activeTab {
	case tabRouting:
		actions = []legendItem{{"t", "trace URL"}, {"d", "doctor"}, {"↑/↓", "select"}, {"enter", "inspect"}}
	case tabConflicts:
		actions = []legendItem{{"r/m", "edit routes"}, {"e", "split routes"}, {"↑/↓", "select"}, {"enter", "open"}}
	case tabControl:
		actions = []legendItem{{"ctrl+s", "refresh"}, {"x", "metric"}, {"z", "restore"}, {"v/u", "TUN off/on"}, {"d", "doctor"}}
	case tabConnections:
		actions = []legendItem{{"t", "trace URL"}, {"d", "doctor"}, {"r/m", "edit routes"}}
	case tabLenses:
		actions = []legendItem{{"tab", "tree/logs"}, {"↑/↓", "move"}, {"space", "expand"}, {"g", "lens"}, {"f", "filter"}}
	case tabSysProxy:
		actions = []legendItem{{"s", "set Pilot proxy"}, {"x", "proxy off"}, {"d", "doctor"}}
	}
	if m.flowDepth >= 2 && (m.activeTab == tabRouting || m.activeTab == tabConflicts) {
		actions = []legendItem{{"r/m", "edit routes"}, {"w", "config"}, {"d", "doctor"}, {"↑/↓", "select"}}
	}
	return lipgloss.JoinVertical(lipgloss.Left, wrapLegendItems(width, actions), wrapLegendItems(width, nav))
}

// Wrap between complete shortcuts instead of truncating the last action.
func wrapLegendItems(width int, items []legendItem) string {
	var lines []string
	line := " "
	for _, item := range items {
		text := commandKeyStyle().Render(" "+item.key+" ") + " " + item.label
		if lipgloss.Width(line)+lipgloss.Width(text)+2 > width && line != " " {
			lines = append(lines, commandLegendBarStyle(width).Render(padRight(line, width)))
			line = " "
		}
		line += text + "  "
	}
	lines = append(lines, commandLegendBarStyle(width).Render(padRight(clampVisibleWidth(line, width), width)))
	return strings.Join(lines, "\n")
}
