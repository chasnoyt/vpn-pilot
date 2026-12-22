package ui

import (
	"fmt"
	"sort"
	"strings"

	"charm.land/lipgloss/v2"
)

type popupKind int

const (
	popupKindProfile popupKind = iota
	popupKindHelp
)

// popupState backs both the profile switcher and the context-aware help
// modal. Selectable popups (profile) use items/selected; static popups (help)
// use body and ignore selection.
type popupState struct {
	kind     popupKind
	title    string
	items    []string
	selected int
	body     string
	footer   string
	scroll   int
}

func newProfilePopup(items []string, active string) *popupState {
	sorted := append([]string(nil), items...)
	sort.Strings(sorted)
	sel := 0
	for i, name := range sorted {
		if name == active {
			sel = i
			break
		}
	}
	return &popupState{
		kind:     popupKindProfile,
		title:    "Client profile",
		items:    sorted,
		selected: sel,
		footer:   "[↑/↓] navigate  [enter] select  [esc] cancel",
	}
}

// newHelpPopup builds a static help modal: hotkeys for the active tab grouped
// by purpose, plus the global status glossary. Body is pre-rendered.
func newHelpPopup(tabName, body string) *popupState {
	return &popupState{
		kind:   popupKindHelp,
		title:  "Help — " + tabName,
		body:   body,
		footer: "[pgup/pgdn] scroll  [esc/?] close",
	}
}

func (p *popupState) moveSel(delta int) {
	if p == nil || p.kind != popupKindProfile || len(p.items) == 0 {
		return
	}
	n := len(p.items)
	p.selected = ((p.selected+delta)%n + n) % n
}

func (p *popupState) current() string {
	if p == nil || len(p.items) == 0 {
		return ""
	}
	return p.items[p.selected]
}

func (p *popupState) isHelp() bool {
	return p != nil && p.kind == popupKindHelp
}

func renderPopup(p *popupState, width int, heights ...int) string {
	if p == nil {
		return ""
	}
	if p.kind == popupKindHelp {
		lines := strings.Split(strings.TrimRight(p.body, "\n"), "\n")
		body := strings.Join(lines, "\n")
		if len(heights) > 0 && heights[0] > 0 {
			page := maxInt(1, heights[0]-5)
			start := clampInt(p.scroll, 0, maxInt(0, len(lines)-page))
			end := minInt(len(lines), start+page)
			body = strings.Join(lines[start:end], "\n")
			if len(lines) > page {
				body += "\n" + dimStyle.Render(fmt.Sprintf("%d-%d / %d", start+1, end, len(lines)))
			}
		}
		if p.footer != "" {
			body += "\n" + dimStyle.Render(p.footer)
		}
		return boxed(p.title, body, borderWarn, helpPopupWidth(width))
	}
	var b strings.Builder
	if len(p.items) == 0 {
		b.WriteString(dimStyle.Render("(no profiles configured)"))
	} else {
		for i, name := range p.items {
			prefix := "  "
			label := name
			if i == p.selected {
				prefix = "▸ "
				label = popupSelectedStyle.Render(" " + name + " ")
				b.WriteString(lipgloss.NewStyle().Foreground(colOK).Render(prefix) + label + "\n")
				continue
			}
			b.WriteString(prefix + label + "\n")
		}
	}
	footer := p.footer
	if footer == "" {
		footer = "[↑/↓] navigate  [enter] select  [esc] cancel"
	}
	b.WriteString("\n" + dimStyle.Render(footer))
	body := strings.TrimRight(b.String(), "\n")
	return boxed(p.title, body, borderWarn, popupWidth(width))
}

// popupWidth picks a reasonable centered width for selection popups.
func popupWidth(terminalWidth int) int {
	const minW, maxW = 40, 60
	w := terminalWidth / 2
	if w < minW {
		w = minW
	}
	if w > maxW {
		w = maxW
	}
	if w > terminalWidth-2 {
		w = terminalWidth - 2
	}
	if w < 20 {
		w = 20
	}
	return w
}

// helpPopupWidth picks a wider frame for the help modal so two-column hotkey
// rows fit without truncation. Caps at 80 cells, scales down for narrow TTYs.
func helpPopupWidth(terminalWidth int) int {
	const minW, maxW = 56, 80
	w := (terminalWidth * 3) / 4
	if w < minW {
		w = minW
	}
	if w > maxW {
		w = maxW
	}
	if w > terminalWidth-2 {
		w = terminalWidth - 2
	}
	if w < 24 {
		w = 24
	}
	return w
}
