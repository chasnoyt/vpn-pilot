package ui

import (
	"strings"

	"charm.land/bubbles/v2/table"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

type routingPreviewConcept int

const (
	routingConceptBuilder routingPreviewConcept = iota
	routingConceptStudio
	routingConceptLayers
)

type routingPreviewModel struct {
	width, height int
	concept       routingPreviewConcept
	focus         int
	preset        int

	rulesTable table.Model
	preview    viewport.Model
	search     textinput.Model
}

type routingPresetMock struct {
	name    string
	status  string
	target  string
	summary string
	effect  string
	rules   []string
}

type routingRuleMock struct {
	group    string
	match    string
	outbound string
	scope    string
	status   string
}

type routingLayerMock struct {
	name    string
	level   string
	summary string
	detail  []string
}

var routingPresetMocks = []routingPresetMock{
	{
		name:    "Corporate split tunnel",
		status:  "on",
		target:  "via:ac-corp",
		summary: "corp domains, private corp nets, Teams",
		effect:  "Work resources go through Cisco; the rest remains direct.",
		rules: []string{
			"domain_suffix: .corp.example.com -> via:ac-corp",
			"ip_cidr: 10.0.0.0/8, 172.16.0.0/12 -> via:ac-corp",
			"process_name: teams.exe -> via:ac-corp",
		},
	},
	{
		name:    "LAN always direct",
		status:  "on",
		target:  "direct",
		summary: "home/lab LAN and printer ranges",
		effect:  "Local devices stay reachable even when full interception is active.",
		rules: []string{
			"ip_cidr: 192.168.0.0/16 -> direct",
			"ip_cidr: 100.64.0.0/10 -> direct",
		},
	},
	{
		name:    "Proxy-only apps",
		status:  "draft",
		target:  "via:karing",
		summary: "browsers and test tools through local SOCKS",
		effect:  "Selected processes use Karing; no extra TUN owner appears.",
		rules: []string{
			"process_name: chrome.exe, curl.exe -> via:karing",
		},
	},
	{
		name:    "Block distractions",
		status:  "off",
		target:  "block",
		summary: "selected domains blocked before default route",
		effect:  "A simple deny layer above all underlay clients.",
		rules: []string{
			"domain_suffix: .ads.example, .tracker.example -> block",
		},
	},
}

var routingRuleMocks = []routingRuleMock{
	{group: "corp", match: "domains ending with .corp.example.com", outbound: "Cisco / ac-corp", scope: "office profile", status: "ok"},
	{group: "corp", match: "corporate private networks", outbound: "Cisco / ac-corp", scope: "office profile", status: "ok"},
	{group: "lan", match: "home and lab networks", outbound: "direct", scope: "global", status: "ok"},
	{group: "apps", match: "Teams process", outbound: "Cisco / ac-corp", scope: "office profile", status: "ok"},
	{group: "apps", match: "Chrome and curl processes", outbound: "Karing proxy", scope: "draft", status: "warn"},
	{group: "geo", match: "RU and private IP databases", outbound: "direct", scope: "exact rule", status: "check"},
	{group: "block", match: "ads and tracker domains", outbound: "block", scope: "disabled preset", status: "off"},
}

var routingLayerMocks = []routingLayerMock{
	{
		name:    "Scenarios",
		level:   "friendly",
		summary: "Ready-made choices like corporate split tunnel and LAN direct.",
		detail: []string{
			"Choose intent first: work resources, local network, selected apps, deny lists.",
			"Each scenario owns a clear target and can be enabled, disabled, or kept as draft.",
			"Good default screen for most users.",
		},
	},
	{
		name:    "Policy groups",
		level:   "structured",
		summary: "Named groups that explain why rules exist.",
		detail: []string{
			"Corp resources: domains, private networks, corporate DNS.",
			"Local access: LAN, lab, printers, hypervisors.",
			"Apps: process-based choices with profile warnings.",
		},
	},
	{
		name:    "Exact conditions",
		level:   "technical",
		summary: "Precise matchers without exposing YAML or sing-box JSON.",
		detail: []string{
			"Domain suffixes, CIDR ranges, geoip tags, process names.",
			"First match wins, but the UI names precedence as priority.",
			"Round-trip all supported fields, including geoip.",
		},
	},
	{
		name:    "Runtime meaning",
		level:   "diagnostic",
		summary: "Human-readable interpretation of generated routing.",
		detail: []string{
			"Default route: Cisco underlay for office profile.",
			"Exceptions: LAN direct, blocked domains denied early.",
			"Warnings explain dead clients before the user saves.",
		},
	},
	{
		name:    "Config file",
		level:   "boundary",
		summary: "Text editors stay responsible for serialized config.",
		detail: []string{
			"Open config in editor remains a separate action outside routing UX.",
			"The TUI can still explain what the saved policy means.",
			"The routing screen should not become a serialization editor.",
		},
	},
}

// RunRoutingPreview starts an isolated routing-workbench mock. It is a UX
// preview only: no config is read, generated, or saved.
func RunRoutingPreview() error {
	p := tea.NewProgram(newRoutingPreviewModel())
	_, err := p.Run()
	return err
}

func newRoutingPreviewModel() routingPreviewModel {
	t := table.New(
		table.WithColumns([]table.Column{
			{Title: "GROUP", Width: 10},
			{Title: "MATCH", Width: 36},
			{Title: "OUTBOUND", Width: 16},
			{Title: "SCOPE", Width: 16},
			{Title: "STATE", Width: 8},
		}),
		table.WithRows(routingTableRows()),
		table.WithWidth(92),
		table.WithHeight(10),
		table.WithFocused(true),
	)
	styles := table.DefaultStyles()
	styles.Header = styles.Header.Foreground(colDim).Bold(true)
	styles.Selected = styles.Selected.Background(colAccent).Foreground(lipgloss.Color("#FFFFFF")).Bold(false)
	t.SetStyles(styles)

	pv := viewport.New(viewport.WithWidth(80), viewport.WithHeight(10))
	pv.KeyMap = viewport.KeyMap{}
	pv.SetContent(routingInterpretationContent(0))

	search := textinput.New()
	search.Prompt = "filter> "
	search.Placeholder = "domain, process, cidr, geoip"
	search.CharLimit = 80
	search.SetValue("corp")
	search.Blur()

	return routingPreviewModel{
		width:      defaultWidth,
		height:     defaultHeight,
		rulesTable: t,
		preview:    pv,
		search:     search,
	}
}

func (m routingPreviewModel) Init() tea.Cmd { return nil }

func (m routingPreviewModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.resizeRoutingPreview()
		return m, tea.ClearScreen
	case tea.KeyMsg:
		switch shortcut(msg) {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		case "1":
			m.concept = routingConceptBuilder
			m.focus = 0
			m.syncRoutingFocus()
			return m, nil
		case "2":
			m.concept = routingConceptStudio
			m.focus = 0
			m.syncRoutingFocus()
			return m, nil
		case "3":
			m.concept = routingConceptLayers
			m.focus = 0
			m.syncRoutingFocus()
			return m, nil
		case "tab":
			m.focus = (m.focus + 1) % m.focusSlots()
			m.syncRoutingFocus()
			return m, nil
		case "shift+tab":
			m.focus = (m.focus + m.focusSlots() - 1) % m.focusSlots()
			m.syncRoutingFocus()
			return m, nil
		case "up", "k":
			if m.concept == routingConceptBuilder && m.focus == 0 {
				m.preset = (m.preset + len(routingPresetMocks) - 1) % len(routingPresetMocks)
				m.preview.SetContent(routingInterpretationContent(m.preset))
				return m, nil
			}
			if m.concept == routingConceptLayers {
				m.focus = (m.focus + len(routingLayerMocks) - 1) % len(routingLayerMocks)
				return m, nil
			}
		case "down", "j":
			if m.concept == routingConceptBuilder && m.focus == 0 {
				m.preset = (m.preset + 1) % len(routingPresetMocks)
				m.preview.SetContent(routingInterpretationContent(m.preset))
				return m, nil
			}
			if m.concept == routingConceptLayers {
				m.focus = (m.focus + 1) % len(routingLayerMocks)
				return m, nil
			}
		case "pgup":
			m.preview.ScrollUp(6)
			return m, nil
		case "pgdown":
			m.preview.ScrollDown(6)
			return m, nil
		}
	}

	var cmd tea.Cmd
	switch {
	case m.concept == routingConceptStudio && m.focus == 0:
		m.rulesTable, cmd = m.rulesTable.Update(msg)
	case m.concept == routingConceptStudio && m.focus == 1:
		m.search, cmd = m.search.Update(msg)
	}
	return m, cmd
}

func (m routingPreviewModel) View() tea.View {
	v := tea.NewView(m.renderRoutingPreview())
	v.AltScreen = true
	v.WindowTitle = "singbox-watchdog routing UX preview"
	return v
}

func (m *routingPreviewModel) resizeRoutingPreview() {
	w := m.width
	if w <= 0 {
		w = defaultWidth
	}
	h := m.height
	if h <= 0 {
		h = defaultHeight
	}
	tableW := maxInt(70, w-8)
	if w >= 120 {
		tableW = (w * 58) / 100
	}
	m.rulesTable.SetWidth(tableW)
	m.rulesTable.SetHeight(maxInt(7, h-14))
	m.preview.SetWidth(maxInt(40, w-8))
	m.preview.SetHeight(maxInt(7, h-16))
	m.search.SetWidth(maxInt(30, minInt(80, w-18)))
}

func (m *routingPreviewModel) syncRoutingFocus() {
	m.rulesTable.Blur()
	m.search.Blur()
	if m.concept == routingConceptStudio && m.focus == 0 {
		m.rulesTable.Focus()
	}
	if m.concept == routingConceptStudio && m.focus == 1 {
		_ = m.search.Focus()
	}
}

func (m routingPreviewModel) focusSlots() int {
	switch m.concept {
	case routingConceptStudio:
		return 2
	case routingConceptLayers:
		return len(routingLayerMocks)
	default:
		return 2
	}
}

func (m routingPreviewModel) renderRoutingPreview() string {
	w := m.width
	if w <= 0 {
		w = defaultWidth
	}
	parts := []string{
		m.renderRoutingHeader(w),
		m.renderRoutingTabs(w),
	}
	switch m.concept {
	case routingConceptStudio:
		parts = append(parts, m.renderRouteStudio(w))
	case routingConceptLayers:
		parts = append(parts, m.renderExpertLayers(w))
	default:
		parts = append(parts, m.renderPolicyBuilder(w))
	}
	parts = append(parts, dimStyle.Render(" 1/2/3 variants  tab focus  arrows navigate  pgup/pgdn preview  q quit "))
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (m routingPreviewModel) renderRoutingHeader(width int) string {
	left := lipgloss.NewStyle().Bold(true).Foreground(colOK).Render(" Routing workbench ")
	mid := dimStyle.Render("profile ") + stStyleOK.Render("office") + dimStyle.Render("  default ") + clientColStyle.Render("via:ac-corp")
	right := lvlWarnStyle.Render("mock only")
	return placeThree(width, left, mid, right)
}

func (m routingPreviewModel) renderRoutingTabs(width int) string {
	names := []string{"1 Policy builder", "2 Rule studio", "3 Abstraction stack"}
	var parts []string
	for i, name := range names {
		style := lipgloss.NewStyle().Padding(0, 1)
		if routingPreviewConcept(i) == m.concept {
			style = style.Bold(true).Background(colAccent).Foreground(lipgloss.Color("#FFFFFF"))
		} else {
			style = style.Foreground(colDim)
		}
		parts = append(parts, style.Render(name))
	}
	line := strings.Join(parts, " ")
	if lipgloss.Width(line) < width {
		line += strings.Repeat(" ", width-lipgloss.Width(line))
	}
	return line
}

func (m routingPreviewModel) renderPolicyBuilder(width int) string {
	if width < 112 {
		return lipgloss.JoinVertical(lipgloss.Left,
			m.renderPresetRail(width),
			m.renderPresetInspector(width),
			m.renderInterpretationPreview(width),
		)
	}
	leftW := 39
	midW := (width - leftW - 4) / 2
	rightW := width - leftW - midW - 4
	return lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(leftW).Render(m.renderPresetRail(leftW)),
		"  ",
		lipgloss.NewStyle().Width(midW).Render(m.renderPresetInspector(midW)),
		"  ",
		lipgloss.NewStyle().Width(rightW).Render(m.renderInterpretationPreview(rightW)),
	)
}

func (m routingPreviewModel) renderPresetRail(width int) string {
	var b strings.Builder
	for i, p := range routingPresetMocks {
		marker := "  "
		if i == m.preset {
			marker = "> "
		}
		status := p.status
		switch p.status {
		case "on":
			status = stStyleOK.Render("on   ")
		case "draft":
			status = lvlWarnStyle.Render("draft")
		case "off":
			status = dimStyle.Render("off  ")
		}
		line := marker + status + " " + truncateTail(p.name, maxInt(10, width-12))
		if i == m.preset && m.focus == 0 {
			line = focusStyle.Render(padRight(line, width-4))
		}
		b.WriteString(line + "\n")
		b.WriteString(dimStyle.Render("    "+truncateTail(p.summary, maxInt(10, width-8))) + "\n")
	}
	return boxed(" Presets as scenarios ", strings.TrimRight(b.String(), "\n"), borderOK, width)
}

func (m routingPreviewModel) renderPresetInspector(width int) string {
	p := routingPresetMocks[m.preset]
	valueW := maxInt(8, width-18)
	lines := []string{
		clientColStyle.Render(p.name) + "  " + dimStyle.Render(p.status),
		"",
		fieldLine("target", truncateTail(humanOutbound(p.target), valueW), 10),
		fieldLine("summary", truncateTail(p.summary, valueW), 10),
		"",
		headerStyle.Render("what this controls"),
	}
	for _, rule := range p.rules {
		lines = append(lines, "  "+truncateTail(humanRule(rule), maxInt(12, width-8)))
	}
	lines = append(lines,
		"",
		headerStyle.Render("model"),
		truncateTail("Intent first; exact conditions stay one layer deeper.", maxInt(12, width-4)),
	)
	return boxed(" Selected preset ", strings.Join(lines, "\n"), borderDim, width)
}

func (m routingPreviewModel) renderInterpretationPreview(width int) string {
	m.preview.SetContent(routingInterpretationContent(m.preset))
	return boxed(" Route interpretation ", m.preview.View(), borderWarn, width)
}

func (m routingPreviewModel) renderRouteStudio(width int) string {
	selected := m.rulesTable.SelectedRow()
	if width < 118 {
		filter := m.renderRouteFilter(width)
		return lipgloss.JoinVertical(lipgloss.Left,
			filter,
			boxed(" Rules table ", m.rulesTable.View(), borderOK, width),
			m.renderRuleInspector(width, selected),
		)
	}
	leftW := (width * 62) / 100
	rightW := width - leftW - 2
	return lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(leftW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderRouteFilter(leftW),
			boxed(" Rules table ", m.rulesTable.View(), borderOK, leftW),
		)),
		"  ",
		lipgloss.NewStyle().Width(rightW).Render(m.renderRuleInspector(rightW, selected)),
	)
}

func (m routingPreviewModel) renderRouteFilter(width int) string {
	hint := dimStyle.Render(truncateTail("future: /domain .corp, /via ac-corp, /geo ru", maxInt(8, width-4)))
	return boxed(" Quick filter / command ", m.search.View()+"\n"+hint, borderDim, width)
}

func (m routingPreviewModel) renderRuleInspector(width int, row table.Row) string {
	if len(row) < 5 {
		return boxed(" Rule inspector ", dimStyle.Render("No rule selected."), borderDim, width)
	}
	valueW := maxInt(8, width-18)
	lines := []string{
		fieldLine("group", truncateTail(row[0], valueW), 10),
		fieldLine("match", truncateTail(row[1], valueW), 10),
		fieldLine("outbound", truncateTail(row[2], valueW), 10),
		fieldLine("scope", truncateTail(row[3], valueW), 10),
		fieldLine("state", truncateTail(row[4], valueW), 10),
		"",
		headerStyle.Render("Bubbles v2 fit"),
		truncateTail("table.Model: dense ordered rule list", maxInt(8, width-4)),
		truncateTail("textinput.Model: quick filter / command palette", maxInt(8, width-4)),
		truncateTail("viewport.Model: generated preview and diagnostics", maxInt(8, width-4)),
		"",
		headerStyle.Render("UX requirement"),
		lvlWarnStyle.Render("geoip") + " " + truncateTail("round-trips as an exact condition layer", maxInt(8, width-11)),
		lvlWarnStyle.Render("profile") + " " + truncateTail("warns when target is outside active profile", maxInt(8, width-13)),
	}
	return boxed(" Rule inspector ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m routingPreviewModel) renderExpertLayers(width int) string {
	if width < 118 {
		simple := m.renderLayerSummary(width)
		detail := m.renderLayerDetail(width)
		preview := boxed(" User-readable runtime meaning ", routingRuntimeMeaning(width), borderDim, width)
		return lipgloss.JoinVertical(lipgloss.Left, simple, detail, preview)
	}
	leftW := (width * 42) / 100
	rightW := width - leftW - 2
	return lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(leftW).Render(m.renderLayerSummary(leftW)),
		"  ",
		lipgloss.NewStyle().Width(rightW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderLayerDetail(rightW),
			boxed(" User-readable runtime meaning ", routingRuntimeMeaning(rightW), borderDim, rightW),
		)),
	)
}

func (m routingPreviewModel) renderLayerSummary(width int) string {
	rows := []struct {
		name   string
		state  string
		detail string
	}{}
	for _, layer := range routingLayerMocks {
		rows = append(rows, struct {
			name   string
			state  string
			detail string
		}{layer.name, layer.level, layer.summary})
	}
	var b strings.Builder
	for i, r := range rows {
		line := padRight(r.name, 17) + padRight(r.state, 11) + truncateTail(r.detail, maxInt(8, width-32))
		if i == m.focus {
			line = focusStyle.Render(padRight(line, width-4))
		}
		b.WriteString(line + "\n")
	}
	return boxed(" Layer navigator ", strings.TrimRight(b.String(), "\n"), borderOK, width)
}

func (m routingPreviewModel) renderLayerDetail(width int) string {
	if len(routingLayerMocks) == 0 {
		return boxed(" Layer detail ", dimStyle.Render("No layers."), borderDim, width)
	}
	idx := m.focus
	if idx < 0 || idx >= len(routingLayerMocks) {
		idx = 0
	}
	layer := routingLayerMocks[idx]
	lines := []string{
		clientColStyle.Render(layer.name) + "  " + dimStyle.Render(layer.level),
		"",
		truncateTail(layer.summary, maxInt(12, width-4)),
		"",
		headerStyle.Render("contains"),
	}
	for _, line := range layer.detail {
		lines = append(lines, "  "+truncateTail(line, maxInt(12, width-8)))
	}
	lines = append(lines,
		"",
		headerStyle.Render("UI stance"),
		truncateTail("Each lower level explains more precisely without becoming a config-file editor.", maxInt(12, width-4)),
	)
	return boxed(" Layer detail ", strings.Join(lines, "\n"), borderWarn, width)
}

func routingTableRows() []table.Row {
	rows := make([]table.Row, 0, len(routingRuleMocks))
	for _, r := range routingRuleMocks {
		status := r.status
		switch r.status {
		case "ok":
			status = "* ok"
		case "warn":
			status = "! warn"
		case "check":
			status = "? check"
		case "off":
			status = "- off"
		}
		rows = append(rows, table.Row{r.group, r.match, r.outbound, r.scope, status})
	}
	return rows
}

func routingInterpretationContent(selected int) string {
	if selected < 0 || selected >= len(routingPresetMocks) {
		selected = 0
	}
	p := routingPresetMocks[selected]
	lines := []string{
		clientColStyle.Render(p.name),
		"",
		fieldLine("status", p.status, 12),
		fieldLine("target", humanOutbound(p.target), 12),
		fieldLine("default", "Office profile uses Cisco unless an earlier rule says otherwise.", 12),
		"",
		headerStyle.Render("traffic affected"),
	}
	for _, rule := range p.rules {
		lines = append(lines, "  "+humanRule(rule))
	}
	lines = append(lines,
		"",
		headerStyle.Render("runtime meaning"),
		truncateTail(p.effect, 96),
		"",
		headerStyle.Render("if target is unavailable"),
		truncateTail(routeFailureMeaning(p.target), 96),
	)
	return strings.Join(lines, "\n")
}

func routingRuntimeMeaning(width int) string {
	lines := []string{
		headerStyle.Render("Priority order"),
		"1. Block list denies selected domains before any VPN target.",
		"2. LAN exceptions stay direct so local devices remain reachable.",
		"3. Corporate resources use Cisco AnyConnect.",
		"4. Draft app rules are ignored until enabled.",
		"5. Everything else follows the profile default.",
		"",
		headerStyle.Render("Health-aware explanation"),
		lvlWarnStyle.Render("OpenVPN waiting") + " affects only rules that target ov-work.",
		lvlErrStyle.Render("Karing frozen") + " would break enabled Karing app routes.",
		stStyleOK.Render("sing-box owner") + " remains the only TUN / DNS routing owner.",
		"",
		dimStyle.Render(truncateTail("This is the kind of interpretation the UI should show instead of serialized config.", maxInt(20, width-4))),
	}
	return strings.Join(lines, "\n")
}

func humanOutbound(out string) string {
	switch out {
	case "direct":
		return "Direct connection"
	case "block":
		return "Block traffic"
	case "via:ac-corp":
		return "Cisco AnyConnect (ac-corp)"
	case "via:karing":
		return "Karing local proxy"
	default:
		if strings.HasPrefix(out, "via:") {
			return "VPN client " + strings.TrimPrefix(out, "via:")
		}
		return out
	}
}

func humanRule(rule string) string {
	replacer := strings.NewReplacer(
		"domain_suffix:", "Domains ending with",
		"ip_cidr:", "Networks",
		"process_name:", "Apps",
		" -> via:ac-corp", " go through Cisco",
		" -> via:karing", " go through Karing",
		" -> direct", " go direct",
		" -> block", " are blocked",
	)
	return replacer.Replace(rule)
}

func routeFailureMeaning(out string) string {
	switch out {
	case "direct":
		return "Nothing depends on a VPN client; traffic still goes out directly."
	case "block":
		return "Block rules do not depend on clients; they continue to deny traffic."
	case "via:ac-corp":
		return "The dashboard should show the Cisco Client as the action to fix."
	case "via:karing":
		return "The dashboard should show Karing proxy health and freeze state."
	default:
		return "The route remains visible with a Client-health warning."
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
