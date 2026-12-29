package ui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/i18n"
)

type firstStartDoneMsg struct {
	SelectedClients []string
	Quit            bool
}

type firstStartModel struct {
	rows     []systemClientRow
	focus    int
	selected map[string]bool
	scanning bool
}

func newFirstStartModel() *firstStartModel {
	return &firstStartModel{selected: map[string]bool{}}
}

func (m *firstStartModel) Init() tea.Cmd {
	return nil
}

func (m *firstStartModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	key, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	switch shortcut(key) {
	case "up", "k":
		if n := len(m.choices()); n > 0 {
			m.focus = (m.focus - 1 + n) % n
		}
	case "down", "j":
		if n := len(m.choices()); n > 0 {
			m.focus = (m.focus + 1) % n
		}
	case " ":
		choices := m.choices()
		if len(choices) > 0 {
			name := firstStartClientName(choices[m.focus])
			if name != "" {
				m.seedSelection()
				m.selected[name] = !m.selected[name]
			}
		}
	case "enter":
		selected := m.selectedClientNames()
		return m, func() tea.Msg {
			return firstStartDoneMsg{SelectedClients: selected}
		}
	case "q", "ctrl+c":
		return m, func() tea.Msg {
			return firstStartDoneMsg{Quit: true}
		}
	}
	return m, nil
}

func (m *firstStartModel) View() tea.View {
	return tea.NewView("")
}

func (m *firstStartModel) renderString(width, height int, alerts []StartupAlert, spin string) string {
	return renderFirstStartScreen(width, height, alerts, m.choices(), m.selected, m.focus, m.scanning, spin)
}

func (m *firstStartModel) setRows(rows []systemClientRow, scanning bool) {
	m.rows = rows
	m.scanning = scanning
	m.seedSelection()
}

func (m *firstStartModel) seedSelection() {
	if m.selected == nil {
		m.selected = map[string]bool{}
	}
	for _, row := range m.choices() {
		name := firstStartClientName(row)
		if name == "" {
			continue
		}
		if _, exists := m.selected[name]; exists {
			continue
		}
		m.selected[name] = rowDefaultSelected(row)
	}
	if n := len(m.choices()); n > 0 && m.focus >= n {
		m.focus = n - 1
	}
}

func (m *firstStartModel) choices() []systemClientRow {
	out := make([]systemClientRow, 0, len(m.rows))
	for _, row := range m.rows {
		if firstStartClientName(row) != "" {
			out = append(out, row)
		}
	}
	return out
}

func (m *firstStartModel) selectedClientNames() []string {
	choices := m.choices()
	m.seedSelection()
	var out []string
	for _, row := range choices {
		name := firstStartClientName(row)
		if m.selected[name] {
			out = append(out, name)
		}
	}
	return out
}

func renderFirstStartScreen(width, height int, alerts []StartupAlert, rows []systemClientRow, selected map[string]bool, focus int, scanning bool, spin string) string {
	if width <= 0 {
		width = defaultWidth
	}
	if height <= 0 {
		height = defaultHeight
	}
	cardW := minInt(88, maxInt(44, width-10))
	lines := []string{
		statusTitleStyle.Render(i18n.Text("Первичный запуск", "First-time setup")),
		dimStyle.Render(i18n.Text("config.yaml пустой, поэтому сейчас можно подготовить автопоиск VPN-клиентов.", "Add VPN clients to your empty config.yaml.")),
		"",
		stStyleOK.Render(i18n.Text("1. Запустите и подключите(!) те VPN-клиенты, которые хотите добавить.", "1. Start and connect the VPN clients you want to add.")),
		stStyleOK.Render(i18n.Text("2. Отметьте найденных клиентов и нажмите Enter.", "2. Select the detected clients and press Enter.")),
		"",
		dimStyle.Render(i18n.Text("Для proxy-клиентов: клиентский TUN выключен, локальный proxy-порт включен.", "For proxy clients, turn off their TUN and enable their local proxy port.")),
		dimStyle.Render(i18n.Text("Порт берется из найденного listener или из пресета клиента.", "The port comes from the detected listener or the client preset.")),
		"",
		renderFirstStartChoices(rows, selected, focus, scanning, spin),
		"",
		lipgloss.NewStyle().Bold(true).Foreground(colOK).Render("[enter] continue") + dimStyle.Render("   [space] toggle   [q] quit"),
	}
	if len(alerts) > 0 {
		lines = append(lines, "", firstStartAlertLine(alerts[0], cardW))
	}
	card := boxed(" First start ", strings.Join(lines, "\n"), borderOK, cardW)
	return fitFrameToWindow(centerBlock(card, width, height), width, height)
}

func renderFirstStartChoices(rows []systemClientRow, selected map[string]bool, focus int, scanning bool, spin string) string {
	if len(rows) == 0 {
		if scanning {
			return renderFirstStartScanLoader(spin)
		}
		return lvlWarnStyle.Render(i18n.Text("Пока не вижу известных VPN-клиентов. Можно продолжить и настроить позже через [w].", "No supported VPN clients detected. Continue now and set them up later in Advanced Wizard [w]."))
	}
	var lines []string
	for i, row := range rows {
		name := firstStartClientName(row)
		if name == "" {
			continue
		}
		cursor := " "
		if i == focus {
			cursor = ">"
		}
		check := "[ ]"
		if selected != nil && selected[name] {
			check = "[x]"
		}
		status := firstStartStatusText(row)
		line := cursor + " " + check + " " + padRight(row.Name, 18) + " " + status
		if i == focus {
			line = popupSelectedStyle.Render(line)
		}
		lines = append(lines, line)
	}
	if len(lines) == 0 {
		return dimStyle.Render(i18n.Text("Известных клиентов пока нет.", "No supported clients detected yet."))
	}
	return strings.Join(lines, "\n")
}

func renderFirstStartScanLoader(spin string) string {
	if strings.TrimSpace(spin) == "" {
		spin = "..."
	}
	return stStyleWarn.Render(spin+" scanning VPN clients") + "\n" +
		dimStyle.Render(i18n.Text("Проверяю адаптеры, локальные proxy-порты и известные клиенты...", "Scanning adapters, local proxy ports, and supported clients..."))
}

func firstStartStatusText(row systemClientRow) string {
	switch row.Status {
	case systemClientRunning:
		return stStyleOK.Render("ready") + dimStyle.Render("  "+strings.Join(row.Signals, "; "))
	case systemClientPresent:
		return lvlWarnStyle.Render("detected, not connected") + dimStyle.Render("  "+strings.Join(row.Signals, "; "))
	case systemClientInstalled:
		return lvlWarnStyle.Render("installed, no ready signal") + dimStyle.Render("  "+strings.Join(row.Signals, "; "))
	case systemClientConfigured:
		return dimStyle.Render("configured")
	case systemClientMissing:
		return lvlErrStyle.Render("missing")
	}
	return dimStyle.Render(strings.Join(row.Signals, "; "))
}

func firstStartAlertLine(alert StartupAlert, width int) string {
	title := strings.TrimSpace(alert.Title)
	if title == "" {
		title = "Startup attention"
	}
	msg := title
	if len(alert.Lines) > 0 {
		msg += ": " + strings.TrimSpace(alert.Lines[0])
	}
	msg = truncateTail(msg, maxInt(16, width-8))
	if alert.Error {
		return lvlErrStyle.Render(msg)
	}
	return lvlWarnStyle.Render(msg)
}

func firstStartClientName(row systemClientRow) string {
	switch row.Kind {
	case config.KindCisco:
		return "anyconnect"
	case config.KindOpenVPN:
		return "openvpn"
	case config.KindKaring:
		return "karing"
	case config.KindV2rayN:
		return "v2rayn"
	case config.KindHiddify:
		return "hiddify"
	case config.KindThrone:
		return "throne"
	case config.KindHapp:
		return "happ"
	case config.KindAmneziaWG:
		return "amneziawg"
	}
	return ""
}

func rowDefaultSelected(row systemClientRow) bool {
	switch row.Type {
	case config.TypeTunnel:
		return row.Status == systemClientRunning
	case config.TypeProxy:
		for _, signal := range row.Signals {
			if strings.HasPrefix(signal, "port ") {
				return true
			}
		}
	}
	return false
}
