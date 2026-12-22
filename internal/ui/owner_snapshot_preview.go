package ui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

type ownerSnapshotPreviewModel struct {
	width, height int
}

type ownerSnapshotMockRoute struct {
	dest     string
	owner    string
	auth     string
	ifIndex  int
	metric   string
	issue    string
	action   string
	severity string
}

var ownerSnapshotMockRoutes = []ownerSnapshotMockRoute{
	{
		dest:     "0.0.0.0/1",
		owner:    "VPN Pilot (sing-box-tun)",
		auth:     "hard win",
		ifIndex:  42,
		metric:   "1+1=2",
		issue:    "none: IPv4 stays on Pilot",
		action:   "OK: no action; Pilot wins",
		severity: "ok",
	},
	{
		dest:     "128.0.0.0/1",
		owner:    "VPN Pilot (sing-box-tun)",
		auth:     "hard win",
		ifIndex:  42,
		metric:   "1+1=2",
		issue:    "none: IPv4 stays on Pilot",
		action:   "OK: no action; Pilot wins",
		severity: "ok",
	},
	{
		dest:     "0.0.0.0/0",
		owner:    "Karing TUN Network Adapter",
		auth:     "standby",
		ifIndex:  60,
		metric:   "0+0=0",
		issue:    "low: scary but bypassed",
		action:   "OK: /1 bypasses it",
		severity: "ok",
	},
	{
		dest:     "0.0.0.0/0",
		owner:    "Wi-Fi",
		auth:     "backup",
		ifIndex:  18,
		metric:   "0+35=35",
		issue:    "none: emergency fallback",
		action:   "OK: fallback only",
		severity: "ok",
	},
	{
		dest:     "::/0",
		owner:    "Karing TUN Network Adapter",
		auth:     "full win",
		ifIndex:  60,
		metric:   "0+0=0",
		issue:    "IPv6 bypasses Pilot",
		action:   "FIX: turn off Karing IPv6/TUN. No Pilot IPv6 guard; ::/0 lets Karing win",
		severity: "warn",
	},
}

var ownerSnapshotMockDNS = []string{
	"VPN Pilot (sing-box-tun): 172.19.0.1",
	"Karing TUN Network Adapter: 10.20.0.1",
}

// RunOwnerSnapshotPreview starts an isolated mock screen for Owner snapshot
// wording. It does not read Windows state.
func RunOwnerSnapshotPreview() error {
	p := tea.NewProgram(newOwnerSnapshotPreviewModel())
	_, err := p.Run()
	return err
}

func newOwnerSnapshotPreviewModel() ownerSnapshotPreviewModel {
	return ownerSnapshotPreviewModel{width: defaultWidth, height: defaultHeight}
}

func (m ownerSnapshotPreviewModel) Init() tea.Cmd {
	return nil
}

func (m ownerSnapshotPreviewModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, tea.ClearScreen
	case tea.KeyMsg:
		switch shortcut(msg) {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		}
	}
	return m, nil
}

func (m ownerSnapshotPreviewModel) View() tea.View {
	v := tea.NewView(renderOwnerSnapshotPreview(m.width))
	v.AltScreen = true
	v.WindowTitle = "singbox-watchdog owner snapshot preview"
	return v
}

func renderOwnerSnapshotPreview(width int) string {
	if width <= 0 {
		width = defaultWidth
	}
	header := renderOwnerSnapshotPreviewHeader(width)
	parts := []string{header, renderOwnerSnapshotVariantA(width)}
	parts = append(parts, dimStyle.Render(" mock only - q/esc quit "))
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func renderOwnerSnapshotPreviewHeader(width int) string {
	left := lipgloss.NewStyle().Bold(true).Foreground(colOK).Render(" Owner Snapshot Preview ")
	mid := dimStyle.Render("Variant A family: issue + action")
	right := lvlInfoStyle.Render("owner authority")
	line := placeThree(width, left, mid, right)
	return padRight(clampVisibleWidth(line, width), width)
}

func renderOwnerSnapshotVariantA(width int) string {
	if width <= 0 {
		width = defaultWidth
	}
	innerW := maxInt(1, width-4)
	var lines []string
	if innerW >= 124 {
		issueW, actionW := ownerSnapshotIssueActionWidths(innerW)
		lines = append(lines, headerStyle.Render(
			padRight("DEST", 15)+
				padRight("OWNER", 31)+
				padRight("AUTH", 11)+
				padRight("IF", 6)+
				padRight("METRIC", 15)+
				padRight("ISSUE", issueW)+
				"ACTION"))
		for _, r := range ownerSnapshotMockRoutes {
			line := padRight(r.dest, 15) +
				padRight(truncateTail(r.owner, 30), 31) +
				padRight(r.auth, 11) +
				padRight(fmt.Sprintf("%d", r.ifIndex), 6) +
				padRight(r.metric, 15) +
				padRight(truncateTail(r.issue, issueW-1), issueW) +
				truncateTail(r.action, actionW)
			lines = append(lines, styleOwnerSnapshotRouteByAction(line, r.action, r.severity))
		}
	} else {
		lines = append(lines, headerStyle.Render(
			padRight("DEST", 15)+
				padRight("OWNER", 33)+
				padRight("IF", 6)+
				"METRIC"))
		for _, r := range ownerSnapshotMockRoutes {
			line := padRight(r.dest, 15) +
				padRight(truncateTail(r.owner, 32), 33) +
				padRight(fmt.Sprintf("%d", r.ifIndex), 6) +
				r.metric
			lines = append(lines, styleOwnerSnapshotRouteByAction(line, r.action, r.severity))
			actionLine := "  ACTION " + r.auth + " - " + r.action
			issueLine := "  ISSUE " + r.issue
			lines = append(lines, styleOwnerSnapshotRouteByAction(truncateTail(actionLine, innerW), r.action, r.severity))
			lines = append(lines, styleOwnerSnapshotRouteByAction(truncateTail(issueLine, innerW), r.action, r.severity))
		}
	}
	lines = append(lines, "", headerStyle.Render("DNS bindings"))
	for _, row := range ownerSnapshotMockDNS {
		lines = append(lines, truncateTail(row, innerW))
	}
	return boxed(" Variant A1: ISSUE + ACTION ", strings.Join(lines, "\n"), borderOK, width)
}

func styleOwnerSnapshotRoute(line, severity string) string {
	switch severity {
	case "ok":
		return stStyleOK.Render(line)
	case "warn":
		return lvlWarnStyle.Render(line)
	case "dim":
		return dimStyle.Render(line)
	default:
		return line
	}
}

func styleOwnerSnapshotRouteByAction(line, action, fallbackSeverity string) string {
	switch {
	case strings.HasPrefix(action, "OK:"):
		return stStyleOK.Render(line)
	case strings.HasPrefix(action, "FIX:"):
		return lvlWarnStyle.Render(line)
	default:
		return styleOwnerSnapshotRoute(line, fallbackSeverity)
	}
}

func ownerSnapshotIssueActionWidths(innerW int) (int, int) {
	fixedW := 78
	remaining := maxInt(18, innerW-fixedW)
	issueW := (remaining * 9) / 20
	if issueW < 22 {
		issueW = 22
	}
	actionW := remaining - issueW
	if actionW < 28 {
		actionW = 28
		issueW = remaining - actionW
		if issueW < 18 {
			issueW = 18
		}
	}
	return issueW, actionW
}
