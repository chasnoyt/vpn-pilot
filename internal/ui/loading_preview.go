package ui

import (
	"strings"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

type loadingPreviewModel struct {
	width, height int
	variant       loaderVariant
	spin          spinner.Model
}

// RunLoadingPreview starts an isolated loader mock. It renders startup and
// shutdown side by side so the two short-lived app states can be compared.
func RunLoadingPreview() error {
	p := tea.NewProgram(newLoadingPreviewModel())
	_, err := p.Run()
	return err
}

func newLoadingPreviewModel() loadingPreviewModel {
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = stStyleWarn
	return loadingPreviewModel{
		width:  defaultWidth,
		height: defaultHeight,
		spin:   sp,
	}
}

func (m loadingPreviewModel) Init() tea.Cmd {
	return m.spin.Tick
}

func (m loadingPreviewModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, tea.ClearScreen
	case tea.KeyMsg:
		switch shortcut(msg) {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		case "1":
			m.variant = loaderVariantCalm
		case "2":
			m.variant = loaderVariantChecklist
		case "3":
			m.variant = loaderVariantCompact
		case "4":
			m.variant = loaderVariantPlane
		case "5":
			m.variant = loaderVariantPlaneWide
		case "6":
			m.variant = loaderVariantPlaneEngines
		case "tab", "right", "l", "down", "j":
			m.variant = (m.variant + 1) % loaderVariantCount
		case "shift+tab", "left", "h", "up", "k":
			m.variant = (m.variant + loaderVariantCount - 1) % loaderVariantCount
		}
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	}
	return m, nil
}

func (m loadingPreviewModel) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "singbox-watchdog loader preview"
	return v
}

func (m loadingPreviewModel) render() string {
	width := m.width
	if width <= 0 {
		width = defaultWidth
	}
	height := m.height
	if height <= 0 {
		height = defaultHeight
	}
	header := m.renderHeader(width)
	tabs := m.renderTabs(width)
	body := m.renderBody(width)
	help := dimStyle.Render(" 1-6 variants  tab next  arrows switch  q quit ")
	return fitFrameToWindow(lipgloss.JoinVertical(lipgloss.Left, header, tabs, body, help), width, height)
}

func (m loadingPreviewModel) renderHeader(width int) string {
	left := lipgloss.NewStyle().Bold(true).Foreground(colOK).Render(" Loader preview ")
	mid := dimStyle.Render("startup + shutdown")
	right := lvlWarnStyle.Render("mock only")
	return placeThree(width, left, mid, right)
}

func (m loadingPreviewModel) renderTabs(width int) string {
	names := []string{"1 calm", "2 checklist", "3 compact", "4 plane", "5 wide plane", "6 engine loader"}
	parts := make([]string, 0, len(names))
	for i, name := range names {
		style := dimStyle
		if loaderVariant(i) == m.variant {
			style = popupSelectedStyle
		}
		parts = append(parts, style.Render(" "+name+" "))
	}
	return lipgloss.NewStyle().Width(width).Render(strings.Join(parts, " "))
}

func (m loadingPreviewModel) renderBody(width int) string {
	spin := m.spin.View()
	if width >= 112 {
		gap := "  "
		paneW := (width - lipgloss.Width(gap)) / 2
		left := renderLoaderCard(paneW, m.variant, loaderPhaseStartup, spin, "office")
		right := renderLoaderCard(width-paneW-lipgloss.Width(gap), m.variant, loaderPhaseShutdown, spin, "office")
		return lipgloss.JoinHorizontal(lipgloss.Top, left, gap, right)
	}
	return lipgloss.JoinVertical(lipgloss.Left,
		renderLoaderCard(width, m.variant, loaderPhaseStartup, spin, "office"),
		renderLoaderCard(width, m.variant, loaderPhaseShutdown, spin, "office"),
	)
}
