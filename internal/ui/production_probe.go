package ui

import (
	"strings"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"singbox-watchdog/internal/events"
)

// RunProductionProbe renders the real production model/spinner without
// starting sing-box, reading config, or launching discovery. It is intentionally
// hidden behind cmd/ui-preview for terminal diagnostics.
func RunProductionProbe() error {
	diag := PrepareTerminalForTUI()
	p := tea.NewProgram(newProductionProbeModel(diag))
	_, err := p.Run()
	return err
}

type productionProbeModel struct {
	model model
	diag  TerminalDiagnostics
}

func newProductionProbeModel(diag TerminalDiagnostics) productionProbeModel {
	m := newModelWithProfiles(10, "probe", map[string][]ClientRow{"probe": {}}, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseStartup
	return productionProbeModel{model: m, diag: diag}
}

func (m productionProbeModel) Init() tea.Cmd {
	return m.model.singboxSpinner.Tick
}

func (m productionProbeModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.model.width, m.model.height = msg.Width, msg.Height
		return m, tea.ClearScreen
	case tea.KeyMsg:
		switch shortcut(msg) {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		}
	case spinner.TickMsg:
		updated, cmd := m.model.updateSpinner(msg)
		m.model = updated.(model)
		return m, cmd
	}
	return m, nil
}

func (m productionProbeModel) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "singbox-watchdog production probe"
	return v
}

func (m productionProbeModel) render() string {
	width := m.model.width
	if width <= 0 {
		width = defaultWidth
	}
	height := m.model.height
	if height <= 0 {
		height = defaultHeight
	}
	header := m.renderHeader(width)
	bodyModel := m.model
	headerH := lipgloss.Height(header)
	bodyModel.height = maxInt(10, height-headerH-1)
	body := bodyModel.renderString()
	help := dimStyle.Render(" q quit ")
	return fitFrameToWindow(lipgloss.JoinVertical(lipgloss.Left, header, "", body, help), width, height)
}

func (m productionProbeModel) renderHeader(width int) string {
	lines := m.diag.SummaryLines()
	for i := range lines {
		lines[i] = truncateTail(lines[i], maxInt(1, width-2))
	}
	return lipgloss.NewStyle().Width(width).Render(strings.Join(lines, "\n"))
}
