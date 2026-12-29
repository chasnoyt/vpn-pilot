package ui

import (
	"strings"

	"charm.land/lipgloss/v2"
)

// buildHelpPopup returns a help popup tailored to the active tab. It lists
// hotkeys grouped by purpose plus a status glossary so users do not need to
// memorise the legend bar or read external docs.
func buildHelpPopup(tab dashboardTab) *popupState {
	name, sections := helpContent(tab)
	return newHelpPopup(name, renderHelpSections(sections))
}

type helpKey struct {
	keys string
	desc string
}

type helpSection struct {
	title string
	items []helpKey
}

func helpContent(tab dashboardTab) (string, []helpSection) {
	common := []helpSection{
		{
			title: "Navigation",
			items: []helpKey{
				{"1 .. 7", "switch tabs (Dashboard / Diagnose / Edit / Control / Connections / Lenses / System proxy)"},
				{"[ / ]", "previous / next tab"},
				{"↑ ↓ (or k j)", "move selection"},
				{"enter", "open the focused item where available"},
				{"b / backspace", "go back"},
				{"pgup / pgdn", "scroll the current page (or this help)"},
				{"ctrl+pgup / ctrl+pgdn", "scroll the log view"},
			},
		},
		{
			title: "Setup & profile",
			items: []helpKey{
				{"r / m", "Routing Master (recommended setup)"},
				{"w", "open Advanced Config wizard"},
				{"e", "edit split-tunnel outbounds (existing rules/groups)"},
				{"p", "switch profile"},
				{"ctrl+s", "refresh VPN client state (installed set is scanned once per start)"},
			},
		},
		{
			title: "Runtime",
			items: []helpKey{
				{"o", "restart sing-box (owner)"},
				{"n", "restart focused VPN client (the top alert's one if it asks for [n])"},
				{"d", "run doctor checks"},
				{"t", "trace a URL through the routing layers"},
				{"c", "clear log view"},
			},
		},
		{
			title: "Misc",
			items: []helpKey{
				{"?", "open this help"},
				{"--lang en|ru", "choose the interface language at launch"},
				{"F12", "performance panel"},
				{"q / ctrl+c", "quit"},
			},
		},
	}

	switch tab {
	case tabControl:
		return "Control", append(common, helpSection{
			title: "Control actions (this tab only)",
			items: []helpKey{
				{"x", "penalize competing VPN-like interfaces (raise metric)"},
				{"z", "restore Automatic metric on competing interfaces"},
				{"v", "disable active proxy-client TUN adapters"},
				{"u", "re-enable previously disabled proxy TUN adapters"},
			},
		})
	case tabRouting:
		return "Diagnose", append(common, helpSection{
			title: "Diagnose tips",
			items: []helpKey{
				{"t", "trace a URL — see DNS / route / target client"},
				{"r / m", "open Routing Master to fix issues found here"},
			},
		})
	case tabConflicts:
		return "Edit routes", append(common, helpSection{
			title: "Edit routes tips",
			items: []helpKey{
				{"r / m", "Routing Master is the primary edit surface"},
				{"w", "Advanced Config exposes raw YAML fields"},
			},
		})
	case tabConnections:
		return "Connections", append(common, helpSection{
			title: "Connections tips",
			items: []helpKey{
				{"—", "Live top-20 connections through sing-box (clash_api /connections)"},
				{"—", "PROC / HOST / OUTBOUND show who is talking to whom"},
				{"—", "Route rules, DNS policy, probe snapshot below"},
			},
		})
	case tabSysProxy:
		return "System proxy", append(common, helpSection{
			title: "System proxy actions (this tab only)",
			items: []helpKey{
				{"s", "point WinINET (HKCU) at a Pilot http proxy inbound"},
				{"x", "turn off the WinINET (HKCU) proxy (ProxyEnable=0)"},
				{"↑ ↓ / j k", "App network env: pick a program (left); its vars show on the right"},
				{"—", "user scope, no elevation, reversible; machine layers are read-only"},
				{"—", "WinHTTP / WinINET / env state + bypass warnings shown above"},
			},
		})
	case tabLenses:
		return "Lenses", append(common, helpSection{
			title: "Lenses (this tab only)",
			items: []helpKey{
				{"tab / ← →", "move focus between blocks (tree ⇄ logs); active block is highlighted"},
				{"↑ ↓", "move within the active block (tree cursor or log scroll)"},
				{"space", "expand/collapse the focused tree node"},
				{"g", "cycle lens (Traffic / Owners / DNS / OSI)"},
				{"f", "toggle problems-only vs all"},
				{"—", "the focused node's facts + action show in the strip below the tree"},
			},
		})
	default:
		return "Dashboard", append(common, helpSection{
			title: "Dashboard tips",
			items: []helpKey{
				{"a", "focus the Actions needed list; enter drills into the fix"},
				{"enter", "open the focused flow card to drill into clients"},
			},
		})
	}
}

// helpStatusGlossary is appended after every tab's sections so users always
// see what each status badge means.
func helpStatusGlossary() helpSection {
	return helpSection{
		title: "Status glossary",
		items: []helpKey{
			{"up", "client is healthy and serving traffic"},
			{"running", "process is alive; health checks not yet conclusive"},
			{"idle", "configured but no recent activity (will auto-probe)"},
			{"degraded", "partial failure; watchdog will retry"},
			{"frozen", "keeps failing; retries slow down to hourly; [n] retries now"},
			{"stopped", "intentionally not running (no auto-restart)"},
		},
	}
}

func renderHelpSections(sections []helpSection) string {
	if len(sections) == 0 {
		sections = []helpSection{{title: "Help", items: []helpKey{{"?", "open this help"}}}}
	}
	sections = append(sections, symptomFixSection(), helpStatusGlossary())

	maxKey := 0
	for _, sec := range sections {
		for _, it := range sec.items {
			if w := lipgloss.Width(it.keys); w > maxKey {
				maxKey = w
			}
		}
	}
	titleStyle := lipgloss.NewStyle().Foreground(colOK).Bold(true)
	keyStyle := lipgloss.NewStyle().Foreground(colWarn).Bold(true)

	var b strings.Builder
	for i, sec := range sections {
		if i > 0 {
			b.WriteString("\n")
		}
		if sec.title != "" {
			b.WriteString(titleStyle.Render(sec.title) + "\n")
		}
		for _, it := range sec.items {
			pad := maxKey - lipgloss.Width(it.keys)
			if pad < 0 {
				pad = 0
			}
			b.WriteString("  " + keyStyle.Render(it.keys) + strings.Repeat(" ", pad) + "  " + it.desc + "\n")
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
