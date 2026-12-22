package ui

import (
	"image/color"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

type previewConcept int

const (
	conceptDashboard previewConcept = iota
	conceptFlowDiagnose
	conceptFlowEdit

	// Hybrid synthesis previews (F1..F4): "Trees as base, Drawer embedded".
	// Shared fixture + drawer skeleton; only the layout differs. See
	// dashboard_preview_hybrid.go.
	conceptHybridMasterDetail
	conceptHybridAccordion
	conceptHybridColumns
	conceptHybridLenses

	// Older dashboard/routing sketches are kept as local render helpers for now,
	// but they are no longer exposed as dashboard-preview tabs.
	conceptInspector
	conceptSheet
	conceptRouteLens
	conceptRoutingPolicy
	conceptRoutingRules
	conceptRoutingLayers
	conceptSynthesisCommand
	conceptSynthesisMap
	conceptSynthesisWorkbench
)

type previewTickMsg time.Time

type previewModel struct {
	width, height int
	concept       previewConcept
	focus         int
	flowFocus     int
	depth         int
	spin          spinner.Model
	logView       viewport.Model
	routing       routingPreviewModel
	now           time.Time

	// Hybrid-preview state (F1..F5). flowFocus doubles as the tree-row cursor
	// for hybrid concepts. live is a REAL model populated from a read-only
	// snapshot so the tree/drawer show actual machine state, not a fixture.
	hybridCollapsed map[string]bool
	hybridLens      int
	problemsOnly    bool
	live            model
}

type previewClient struct {
	name       string
	state      string
	runState   string
	watchState string
	launcher   string
	probe      string
	runBy      string
	kind       string
	source     string
	route      string
	pid        string
	uptime     string
	restarts   string
	lastSignal string
	action     string
}

type previewSystemClient struct {
	name    string
	state   string
	signal  string
	watch   string
	meaning string
}

type previewLogEntry struct {
	time    string
	level   string
	source  string
	client  string
	message string
}

type statusCol struct {
	name  string
	value string
	width int
}

var previewClients = []previewClient{
	{
		name:       "sing-box",
		state:      "restarting",
		runState:   "restarting",
		watchState: "observed",
		launcher:   "launch",
		probe:      "process/tun",
		runBy:      "watchdog/tun",
		kind:       "core",
		source:     "./sing-box/sing-box.exe",
		route:      "default route, DNS, full interception",
		pid:        "9132",
		uptime:     "2s",
		restarts:   "1/10",
		lastSignal: "TUN inbound starting",
		action:     "sing-box is restarting; clients remain underlay clients",
	},
	{
		name:       "acme-anyconnect",
		state:      "up",
		runState:   "running",
		watchState: "observed",
		launcher:   "attach",
		probe:      "adapter",
		runBy:      "user/tunnel",
		kind:       "cisco",
		source:     "Cisco AnyConnect Secure Mobility Client",
		route:      "corp.example.com, git.internal",
		pid:        "-",
		uptime:     "native",
		restarts:   "-",
		lastSignal: "adapter present, default route not owned by client",
		action:     "no action; native GUI owns authentication",
	},
	{
		name:       "ov-work",
		state:      "present",
		runState:   "waiting",
		watchState: "observed",
		launcher:   "attach",
		probe:      "adapter",
		runBy:      "user/tunnel",
		kind:       "openvpn",
		source:     "OpenVPN Data Channel Offload",
		route:      "*.dev.internal",
		pid:        "-",
		uptime:     "waiting",
		restarts:   "-",
		lastSignal: "binary present, adapter missing",
		action:     "connect profile Work in OpenVPN GUI",
	},
	{
		name:       "v2rayn-local",
		state:      "down",
		runState:   "stopped",
		watchState: "observed",
		launcher:   "attach",
		probe:      "port",
		runBy:      "user/proxy",
		kind:       "v2rayn",
		source:     "SOCKS 127.0.0.1:10808",
		route:      "ai.example.net",
		pid:        "-",
		uptime:     "0s",
		restarts:   "-",
		lastSignal: "port 10808 refused",
		action:     "start v2rayN or disable this route",
	},
	{
		name:       "karing-sg",
		state:      "frozen",
		runState:   "frozen",
		watchState: "observed",
		launcher:   "launch",
		probe:      "port",
		runBy:      "watchdog/proxy",
		kind:       "karing",
		source:     "SOCKS 127.0.0.1:7890",
		route:      "streaming, test lab",
		pid:        "8420",
		uptime:     "7s",
		restarts:   "3/3",
		lastSignal: "process exited before binding port",
		action:     "inspect Karing profile; user restart clears freeze",
	},
}

var previewSystemClients = []previewSystemClient{
	{name: "OpenVPN GUI", state: "present", signal: "adapter OpenVPN Data; binary openvpn-gui.exe", watch: "active: ov-work", meaning: "native GUI owns auth"},
	{name: "Cisco AnyConnect", state: "running", signal: "adapter Cisco AnyConnect", watch: "active: acme-anyconnect", meaning: "underlay is ready"},
	{name: "v2rayN", state: "installed", signal: "binary v2rayN.exe; no port", watch: "configured: v2rayn-local", meaning: "proxy is configured but not listening"},
	{name: "Karing", state: "present", signal: "binary karing.exe; port closed", watch: "configured: karing-sg", meaning: "launchable, currently frozen"},
}

var previewLogs = []previewLogEntry{
	{time: "22:14:01", level: "INFO", source: "sup", client: "-", message: "profile office activated"},
	{time: "22:14:01", level: "INFO", source: "activ", client: "acme-anyconnect", message: "attach watcher: adapter already up"},
	{time: "22:14:02", level: "WARN", source: "activ", client: "ov-work", message: "adapter not visible yet; waiting for native GUI"},
	{time: "22:14:02", level: "INFO", source: "sup", client: "sing-box", message: "generated ./sing-box/sing-box.effective.json"},
	{time: "22:14:02", level: "INFO", source: "singbox", client: "sing-box", message: "inbound/tun VPN Pilot (sing-box-tun) starting"},
	{time: "22:14:03", level: "INFO", source: "singbox", client: "sing-box", message: "route final=direct rules=4 dns_rules=2"},
	{time: "22:14:05", level: "WARN", source: "activ", client: "v2rayn-local", message: "proxy port 10808 is closed"},
	{time: "22:14:07", level: "ERROR", source: "activ", client: "karing-sg", message: "exited quickly; restart window 3/3"},
}

var diagnoseTraceRows = []struct {
	step     string
	decision string
	owner    string
	status   string
}{
	{"1", "DNS rule: default", "sing-box DNS", "ok"},
	{"2", "route match: AI / dev sites", "rules/apps", "ok"},
	{"3", "outbound: v2rayN proxy", "v2rayn-local", "down"},
	{"4", "provider signal", "127.0.0.1:10808", "refused"},
	{"5", "fallback", "none", "blocked by rule"},
}

var diagnoseDrillChoices = []struct {
	name   string
	target string
	detail string
}{
	{"Matched route", "AI / dev sites", "domain suffix ai.example.net points to v2rayN"},
	{"Provider", "v2rayn-local", "configured proxy port 10808 is closed"},
	{"Edit option", "change target", "send this traffic to Karing, Cisco, direct, or block"},
}

var diagnoseFixActions = []struct {
	name   string
	owner  string
	detail string
}{
	{"External fix", "v2rayN", "open v2rayN and start the profile exposing SOCKS 127.0.0.1:10808"},
	{"Internal edit", "routing policy", "change AI / dev sites target to Karing or direct"},
	{"Disable route", "office profile", "turn off this group until the proxy is available"},
}

var policyOverviewRows = []struct {
	group  string
	target string
	scope  string
	state  string
}{
	{"Corporate resources", "Cisco", "office", "on"},
	{"LAN always direct", "direct", "global", "on"},
	{"AI / dev sites", "v2rayN", "office", "broken"},
	{"Proxy-only apps", "Karing", "draft", "draft"},
	{"Block distractions", "block", "global", "off"},
}

var addRouteFields = []struct {
	name  string
	value string
}{
	{"traffic", "domain suffix: .example.ai"},
	{"target", "Karing proxy"},
	{"scope", "office profile"},
	{"group", "AI / dev sites"},
	{"priority", "after LAN direct, before default"},
}

var saveReviewActions = []struct {
	name   string
	state  string
	detail string
}{
	{"Preview impact", "done", "default route and DNS behavior stay unchanged"},
	{"Validate", "warn", "Karing is frozen now; route will be degraded until fixed"},
	{"Save policy", "ready", "write YAML policy and regenerate effective config on restart"},
}

// RunDashboardPreview starts an isolated dashboard mock used to compare UX
// concepts. It does not read config.yaml and does not touch the orchestrator.
func RunDashboardPreview() error {
	m := newPreviewModel()
	m.live = liveHybridModel() // real read-only snapshot for the F1..F4 hybrid tabs
	p := tea.NewProgram(m)
	_, err := p.Run()
	return err
}

func newPreviewModel() previewModel {
	lv := viewport.New(viewport.WithWidth(80), viewport.WithHeight(8))
	lv.KeyMap = viewport.KeyMap{}
	lv.SetContent(formatPreviewLogs(80))
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	return previewModel{
		width:           defaultWidth,
		height:          defaultHeight,
		spin:            sp,
		logView:         lv,
		routing:         newRoutingPreviewModel(),
		now:             time.Now(),
		hybridCollapsed: map[string]bool{},
		hybridLens:      1, // Owners lens carries the live tree
	}
}

func (m previewModel) Init() tea.Cmd {
	return tea.Batch(m.spin.Tick, previewTickEvery(time.Second))
}

func (m previewModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.resizeLogView()
		m.routing.width, m.routing.height = msg.Width, msg.Height
		m.routing.resizeRoutingPreview()
		return m, tea.ClearScreen
	case tea.KeyMsg:
		switch shortcut(msg) {
		case "q", "ctrl+c", "esc":
			return m, tea.Quit
		case "1":
			m.concept = conceptDashboard
			m.depth = 0
			m.flowFocus = 0
			return m, nil
		case "2":
			m.concept = conceptFlowDiagnose
			m.depth = 0
			m.flowFocus = 0
			return m, nil
		case "3":
			m.concept = conceptFlowEdit
			m.depth = 0
			m.flowFocus = 0
			return m, nil
		case "4":
			m.concept = conceptHybridMasterDetail
			m = m.focusFirstProblem()
			return m, nil
		case "5":
			m.concept = conceptHybridAccordion
			m = m.focusFirstProblem()
			return m, nil
		case "6":
			m.concept = conceptHybridColumns
			m = m.focusFirstProblem()
			return m, nil
		case "7":
			m.concept = conceptHybridLenses
			m = m.focusFirstProblem()
			return m, nil
		case "f":
			if m.isHybridConcept() {
				m.problemsOnly = !m.problemsOnly
				m = m.focusFirstProblem()
			}
			return m, nil
		case "g":
			if m.concept == conceptHybridLenses {
				m.hybridLens = (m.hybridLens + 1) % len(hybridLensNames)
			}
			return m, nil
		case "enter":
			m = m.enterFlow()
			return m, nil
		case " ", "space":
			if m.isHybridConcept() {
				m = m.toggleHybridCollapse()
			}
			return m, nil
		case "backspace", "b":
			if m.depth > 0 {
				m.depth--
				m.flowFocus = 0
			}
			return m, nil
		case "tab", "right", "l", "down", "j":
			m.moveFlowFocus(1)
			return m, nil
		case "shift+tab", "left", "h", "up", "k":
			m.moveFlowFocus(-1)
			return m, nil
		case "pgup":
			m.logView.ScrollUp(5)
			return m, nil
		case "pgdown":
			m.logView.ScrollDown(5)
			return m, nil
		}
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		return m, cmd
	case previewTickMsg:
		m.now = time.Time(msg)
		return m, previewTickEvery(time.Second)
	}
	return m, nil
}

func (m previewModel) enterFlow() previewModel {
	if m.isHybridConcept() {
		// Expand/collapse moved to Space (handled in Update); Enter is a no-op
		// on hybrid trees for now.
		return m
	}
	switch m.concept {
	case conceptDashboard:
		if m.flowFocus == 0 {
			m.concept = conceptFlowDiagnose
		} else {
			m.concept = conceptFlowEdit
		}
		m.depth = 0
		m.flowFocus = 0
	case conceptFlowDiagnose, conceptFlowEdit:
		if m.depth < 2 {
			m.depth++
			m.flowFocus = 0
		}
	}
	return m
}

func (m *previewModel) moveFlowFocus(delta int) {
	n := m.flowFocusCount()
	if n <= 0 {
		m.flowFocus = 0
		return
	}
	m.flowFocus = (m.flowFocus + delta + n) % n
}

func (m previewModel) flowFocusCount() int {
	if m.isHybridConcept() {
		return m.hybridFocusCount()
	}
	switch m.concept {
	case conceptDashboard:
		return 2
	case conceptFlowDiagnose:
		switch m.depth {
		case 0:
			return len(diagnoseTraceRows)
		case 1:
			return len(diagnoseDrillChoices)
		default:
			return len(diagnoseFixActions)
		}
	case conceptFlowEdit:
		switch m.depth {
		case 0:
			return len(policyOverviewRows)
		case 1:
			return len(addRouteFields)
		default:
			return len(saveReviewActions)
		}
	default:
		return len(previewClients)
	}
}

func (m previewModel) isRoutingConcept() bool {
	return m.concept == conceptRoutingPolicy ||
		m.concept == conceptRoutingRules ||
		m.concept == conceptRoutingLayers
}

func (m previewModel) isFlowConcept() bool {
	return m.concept == conceptDashboard ||
		m.concept == conceptFlowDiagnose ||
		m.concept == conceptFlowEdit
}

func (m previewModel) updateRoutingDashboardPreview(msg tea.Msg) (tea.Model, tea.Cmd) {
	next, cmd := m.routing.Update(msg)
	if rm, ok := next.(routingPreviewModel); ok {
		switch m.concept {
		case conceptRoutingPolicy:
			rm.concept = routingConceptBuilder
		case conceptRoutingRules:
			rm.concept = routingConceptStudio
		case conceptRoutingLayers:
			rm.concept = routingConceptLayers
		}
		m.routing = rm
	}
	return m, cmd
}

func (m previewModel) View() tea.View {
	v := tea.NewView(m.render())
	v.AltScreen = true
	v.WindowTitle = "singbox-watchdog dashboard preview"
	return v
}

func (m *previewModel) resizeLogView() {
	w := maxInt(20, m.width-6)
	h := maxInt(4, m.height/4)
	m.logView.SetWidth(w)
	m.logView.SetHeight(h)
}

func (m previewModel) render() string {
	w := m.width
	if w <= 0 {
		w = defaultWidth
	}
	if m.height <= 0 {
		m.height = defaultHeight
	}

	parts := []string{
		m.renderPreviewHeader(w),
		m.renderConceptTabs(w),
	}
	switch m.concept {
	case conceptFlowDiagnose:
		parts = append(parts, m.renderSynthesisMapLayout(w))
	case conceptFlowEdit:
		parts = append(parts, m.renderSynthesisWorkbenchLayout(w))
	case conceptDashboard:
		parts = append(parts, m.renderSynthesisCommandLayout(w))
	case conceptHybridMasterDetail:
		parts = append(parts, m.renderHybridMasterDetail(w))
	case conceptHybridAccordion:
		parts = append(parts, m.renderHybridAccordion(w))
	case conceptHybridColumns:
		parts = append(parts, m.renderHybridColumns(w))
	case conceptHybridLenses:
		parts = append(parts, m.renderHybridLenses(w))
	default:
		parts = append(parts, m.renderSynthesisCommandLayout(w))
	}
	parts = append(parts, dimStyle.Render(" 1-3 flow · 4-7 hybrid (F1-F4) · arrows move · space expand · f problems/all · g lens · b back · q quit "))
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (m previewModel) renderPreviewHeader(width int) string {
	left := lipgloss.NewStyle().Bold(true).Foreground(colOK).Render(" VPN Routing ")
	mid := dimStyle.Render("profile ") + stStyleOK.Render("office") + dimStyle.Render("  config_mode ") + lvlInfoStyle.Render("auto")
	right := dimStyle.Render(m.now.Format("15:04:05"))
	return placeThree(width, left, mid, right)
}

func (m previewModel) renderConceptTabs(width int) string {
	tabs := []struct {
		concept previewConcept
		label   string
	}{
		{conceptDashboard, "1 Dashboard"},
		{conceptFlowDiagnose, "2 Diagnose"},
		{conceptFlowEdit, "3 Edit routes"},
		{conceptHybridMasterDetail, "4 F1 master-detail"},
		{conceptHybridAccordion, "5 F2 accordion"},
		{conceptHybridColumns, "6 F3 columns"},
		{conceptHybridLenses, "7 F4 lenses"},
	}
	var parts []string
	for _, t := range tabs {
		style := lipgloss.NewStyle().Padding(0, 1)
		if t.concept == m.concept {
			style = style.Bold(true).Background(colAccent).Foreground(lipgloss.Color("#FFFFFF"))
		} else {
			style = style.Foreground(colDim)
		}
		parts = append(parts, style.Render(t.label))
	}
	var rows []string
	var row string
	for _, part := range parts {
		next := part
		if row != "" {
			next = row + " " + part
		}
		if row != "" && lipgloss.Width(next) > width {
			rows = append(rows, row)
			row = part
			continue
		}
		row = next
	}
	if row != "" {
		rows = append(rows, row)
	}
	for i, line := range rows {
		if lipgloss.Width(line) < width {
			rows[i] = line + strings.Repeat(" ", width-lipgloss.Width(line))
		}
	}
	return strings.Join(rows, "\n")
}

func (m previewModel) renderDashboardRouting(width int, concept routingPreviewConcept) string {
	r := m.routing
	r.width = width
	r.height = m.height
	r.concept = concept
	r.resizeRoutingPreview()
	switch concept {
	case routingConceptStudio:
		return r.renderRouteStudio(width)
	case routingConceptLayers:
		return r.renderExpertLayers(width)
	default:
		return r.renderPolicyBuilder(width)
	}
}

func (m previewModel) renderInspectorLayout(width int) string {
	body := []string{
		m.renderStatusTable(width),
		m.renderClientCards(width, false),
		m.renderInspectorMain(width, " Client inspector "),
		m.renderLogsPreview(width),
	}
	return lipgloss.JoinVertical(lipgloss.Left, body...)
}

func (m previewModel) renderSheetLayout(width int) string {
	body := []string{
		m.renderStatusForm(width),
		m.renderClientCards(width, true),
		m.renderSheetMain(width),
		m.renderLogsPreview(width),
	}
	return lipgloss.JoinVertical(lipgloss.Left, body...)
}

func (m previewModel) renderRouteLensLayout(width int) string {
	body := []string{
		m.renderStatusLedger(width),
		m.renderClientCards(width, false),
		m.renderRouteLensMain(width),
		m.renderLogsPreview(width),
	}
	return lipgloss.JoinVertical(lipgloss.Left, body...)
}

func (m previewModel) renderSynthesisCommandLayout(width int) string {
	parts := []string{
		m.renderSynthesisHero(width, "Variant A: Two-Dashboard", "One main dashboard with two obvious doors: diagnose a broken destination, or change routing policy while everything works."),
		m.renderSynthesisStatus(width),
		m.renderFlowBreadcrumb(width),
		m.renderFlowEntryPanel(width),
		m.renderClientCards(width, true),
	}
	if width < 118 {
		parts = append(parts,
			m.renderTroubleshootQuery(width),
			m.renderPolicyOverview(width),
			m.renderActionsPanel(width),
			m.renderSystemInventory(width),
		)
		parts = append(parts, m.renderLogsPreview(width))
		return lipgloss.JoinVertical(lipgloss.Left, parts...)
	}
	leftW := (width * 42) / 100
	midW := (width * 31) / 100
	rightW := width - leftW - midW - 4
	parts = append(parts, lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(leftW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderTroubleshootQuery(leftW),
			m.renderTroubleshootTrace(leftW),
		)),
		"  ",
		lipgloss.NewStyle().Width(midW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderPolicyOverview(midW),
			m.renderSelectedClientCompact(midW),
		)),
		"  ",
		lipgloss.NewStyle().Width(rightW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderActionsPanel(rightW),
			m.renderProgramAdvice(rightW),
		)),
	))
	parts = append(parts, m.renderLogsPreview(width))
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (m previewModel) renderSynthesisMapLayout(width int) string {
	parts := []string{
		m.renderSynthesisHero(width, "Variant B: Diagnose-first", "Optimized for the user who came because a site does not open: query, route trace, culprit, advice, then drill down."),
		m.renderSynthesisStatus(width),
		m.renderFlowBreadcrumb(width),
		m.renderTroubleshootQuery(width),
	}
	if m.depth == 1 {
		if width < 118 {
			parts = append(parts,
				m.renderNestedRouteDetail(width),
				m.renderProgramAdvice(width),
				m.renderActionsPanel(width),
			)
			parts = append(parts, m.renderLogsPreview(width))
			return lipgloss.JoinVertical(lipgloss.Left, parts...)
		}
		leftW := (width * 58) / 100
		rightW := width - leftW - 2
		parts = append(parts, lipgloss.JoinHorizontal(lipgloss.Top,
			lipgloss.NewStyle().Width(leftW).Render(m.renderNestedRouteDetail(leftW)),
			"  ",
			lipgloss.NewStyle().Width(rightW).Render(lipgloss.JoinVertical(lipgloss.Left,
				m.renderProgramAdvice(rightW),
				m.renderActionsPanel(rightW),
			)),
		))
		parts = append(parts, m.renderLogsPreview(width))
		return lipgloss.JoinVertical(lipgloss.Left, parts...)
	}
	if m.depth >= 2 {
		if width < 118 {
			parts = append(parts,
				m.renderDiagnoseFixActions(width),
				m.renderProgramAdvice(width),
				m.renderClientHealthRail(width),
			)
			parts = append(parts, m.renderLogsPreview(width))
			return lipgloss.JoinVertical(lipgloss.Left, parts...)
		}
		leftW := (width * 56) / 100
		rightW := width - leftW - 2
		parts = append(parts, lipgloss.JoinHorizontal(lipgloss.Top,
			lipgloss.NewStyle().Width(leftW).Render(m.renderDiagnoseFixActions(leftW)),
			"  ",
			lipgloss.NewStyle().Width(rightW).Render(lipgloss.JoinVertical(lipgloss.Left,
				m.renderProgramAdvice(rightW),
				m.renderClientHealthRail(rightW),
			)),
		))
		parts = append(parts, m.renderLogsPreview(width))
		return lipgloss.JoinVertical(lipgloss.Left, parts...)
	}
	if width < 118 {
		parts = append(parts,
			m.renderTroubleshootTrace(width),
			m.renderClientHealthRail(width),
			m.renderProgramAdvice(width),
			m.renderActionsPanel(width),
		)
		parts = append(parts, m.renderLogsPreview(width))
		return lipgloss.JoinVertical(lipgloss.Left, parts...)
	}
	leftW := (width * 58) / 100
	rightW := width - leftW - 2
	parts = append(parts, lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(leftW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderTroubleshootTrace(leftW),
		)),
		"  ",
		lipgloss.NewStyle().Width(rightW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderClientHealthRail(rightW),
			m.renderProgramAdvice(rightW),
		)),
	))
	parts = append(parts, m.renderLogsPreview(width))
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (m previewModel) renderSynthesisWorkbenchLayout(width int) string {
	parts := []string{
		m.renderSynthesisHero(width, "Variant C: Routing edit workbench", "Optimized for the calm flow: choose what traffic should change, choose target client, preview impact, validate, save."),
		m.renderSynthesisStatus(width),
		m.renderFlowBreadcrumb(width),
	}
	if m.depth == 1 {
		if width < 118 {
			parts = append(parts,
				m.renderAddRouteWizard(width),
				m.renderClientRouteMatrix(width),
				m.renderRuleStudioMini(width),
			)
			parts = append(parts, m.renderLogsPreview(width))
			return lipgloss.JoinVertical(lipgloss.Left, parts...)
		}
		leftW := (width * 52) / 100
		rightW := width - leftW - 2
		parts = append(parts, lipgloss.JoinHorizontal(lipgloss.Top,
			lipgloss.NewStyle().Width(leftW).Render(lipgloss.JoinVertical(lipgloss.Left,
				m.renderAddRouteWizard(leftW),
				m.renderRuleStudioMini(leftW),
			)),
			"  ",
			lipgloss.NewStyle().Width(rightW).Render(m.renderClientRouteMatrix(rightW)),
		))
		parts = append(parts, m.renderLogsPreview(width))
		return lipgloss.JoinVertical(lipgloss.Left, parts...)
	}
	if m.depth >= 2 {
		if width < 118 {
			parts = append(parts,
				m.renderImpactReview(width),
				m.renderPolicyGuardrails(width),
			)
			parts = append(parts, m.renderLogsPreview(width))
			return lipgloss.JoinVertical(lipgloss.Left, parts...)
		}
		leftW := (width * 55) / 100
		rightW := width - leftW - 2
		parts = append(parts, lipgloss.JoinHorizontal(lipgloss.Top,
			lipgloss.NewStyle().Width(leftW).Render(m.renderImpactReview(leftW)),
			"  ",
			lipgloss.NewStyle().Width(rightW).Render(m.renderPolicyGuardrails(rightW)),
		))
		parts = append(parts, m.renderLogsPreview(width))
		return lipgloss.JoinVertical(lipgloss.Left, parts...)
	}
	if width < 118 {
		parts = append(parts,
			m.renderPolicyOverview(width),
			m.renderClientRouteMatrix(width),
			m.renderPolicyGuardrails(width),
		)
		parts = append(parts, m.renderLogsPreview(width))
		return lipgloss.JoinVertical(lipgloss.Left, parts...)
	}
	leftW := 38
	midW := (width - leftW - 4) / 2
	rightW := width - leftW - midW - 4
	parts = append(parts, lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(leftW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderPolicyOverview(leftW),
			m.renderClientRouteMatrix(leftW),
		)),
		"  ",
		lipgloss.NewStyle().Width(midW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderRuleStudioMini(midW),
		)),
		"  ",
		lipgloss.NewStyle().Width(rightW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderPolicyGuardrails(rightW),
		)),
	))
	parts = append(parts, m.renderLogsPreview(width))
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (m previewModel) renderSynthesisHero(width int, title, summary string) string {
	body := headerStyle.Render(title) + "\n" +
		truncateTail(summary, maxInt(20, width-4)) + "\n" +
		dimStyle.Render("Mock only: a synthesis target for the future main dashboard, not the production view yet.")
	return boxed(" Dashboard synthesis ", body, borderOK, width)
}

func (m previewModel) renderSynthesisStatus(width int) string {
	cols := []statusCol{
		{name: "PROFILE", value: stStyleOK.Render("office"), width: 14},
		{name: "ROUTING", value: lvlWarnStyle.Render("degraded"), width: 16},
		{name: "OWNER", value: m.animatedState("restarting"), width: 18},
		{name: "CLIENTS", value: lvlWarnStyle.Render("3/5 ready"), width: 18},
		{name: "ACTIONS", value: lvlErrStyle.Render("3 open"), width: 14},
		{name: "VIEW", value: dimStyle.Render("synthesis"), width: 14},
	}
	return renderStatusColumns(cols, width, lipgloss.Color("#102019"))
}

func (m previewModel) renderFlowBreadcrumb(width int) string {
	parts := []string{"Dashboard"}
	switch m.concept {
	case conceptFlowDiagnose:
		parts = append(parts, "Diagnose destination")
		if m.depth >= 1 {
			parts = append(parts, "Route / provider detail")
		}
		if m.depth >= 2 {
			parts = append(parts, "Fix choice")
		}
	case conceptFlowEdit:
		parts = append(parts, "Routing policy")
		if m.depth >= 1 {
			parts = append(parts, "Edit route")
		}
		if m.depth >= 2 {
			parts = append(parts, "Impact + save")
		}
	default:
		parts = append(parts, "Choose flow")
	}
	line := dimStyle.Render("path ") + stStyleOK.Render(strings.Join(parts, " > "))
	return lipgloss.NewStyle().
		Width(width).
		Background(lipgloss.Color("#111820")).
		Render(padRight(" "+truncateTail(line, maxInt(1, width-2)), width))
}

func (m previewModel) renderFlowEntryPanel(width int) string {
	left := headerStyle.Render("Flow 1: diagnose") + "\n" +
		lvlWarnStyle.Render("site/app does not work") + "\n" +
		dimStyle.Render(truncateTail("Enter domain, IP, or process -> trace DNS/routing/client -> show culprit and action.", maxInt(20, width/2-6)))
	right := headerStyle.Render("Flow 2: edit routing") + "\n" +
		stStyleOK.Render("everything works") + "\n" +
		dimStyle.Render(truncateTail("Choose traffic -> choose VPN target -> preview impact -> validate -> save policy.", maxInt(20, width/2-6)))
	if width < 90 {
		rows := []string{left, "", right}
		if m.flowFocus == 0 {
			rows[0] = "> " + rows[0]
		}
		if m.flowFocus == 1 {
			rows[2] = "> " + rows[2]
		}
		return boxed(" User flows ", strings.Join(rows, "\n"), borderOK, width)
	}
	leftW := width/2 - 1
	rightW := width - leftW - 2
	leftBorder := borderWarn
	rightBorder := borderOK
	if m.flowFocus == 0 {
		left = "> " + left
		leftBorder = borderOK
	}
	if m.flowFocus == 1 {
		right = "> " + right
		rightBorder = borderWarn
	}
	body := lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(leftW).Render(boxed(" Diagnose ", left, leftBorder, leftW)),
		"  ",
		lipgloss.NewStyle().Width(rightW).Render(boxed(" Edit ", right, rightBorder, rightW)),
	)
	return body
}

func (m previewModel) renderTroubleshootQuery(width int) string {
	lines := []string{
		headerStyle.Render("Nested path"),
		dimStyle.Render("Dashboard > Diagnose destination > Route detail"),
		"",
		fieldLine("input", "https://ai.example.net/chat", 12),
		fieldLine("profile", "office", 12),
		fieldLine("process", "chrome.exe", 12),
		fieldLine("result", lvlErrStyle.Render("not reachable"), 12),
		"",
		headerStyle.Render("next drill-down"),
		truncateTail("open matched rule, open v2rayN provider, or edit this route target", maxInt(12, width-4)),
	}
	return boxed(" Diagnose query ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m previewModel) renderTroubleshootTrace(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("STEP", 8)+padRight("DECISION", 26)+padRight("OWNER", 20)+"STATUS") + "\n")
	for i, r := range diagnoseTraceRows {
		status := stateLabel(r.status)
		if r.status == "ok" {
			status = stStyleOK.Render("* ok")
		}
		if r.status == "refused" || r.status == "blocked by rule" {
			status = lvlErrStyle.Render("* " + r.status)
		}
		line := padRight(r.step, 8) +
			padRight(truncateTail(r.decision, 25), 26) +
			padRight(truncateTail(r.owner, 19), 20) +
			truncateTail(status, maxInt(8, width-58))
		if m.concept == conceptFlowDiagnose && m.depth == 0 && i == m.flowFocus {
			line = focusStyle.Render(padRight(line, maxInt(1, width-4)))
		}
		b.WriteString(line + "\n")
	}
	return boxed(" Route trace ", strings.TrimRight(b.String(), "\n"), borderErr, width)
}

func (m previewModel) renderNestedRouteDetail(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("OPEN", 17)+padRight("TARGET", 18)+"MEANING") + "\n")
	for i, row := range diagnoseDrillChoices {
		line := padRight(truncateTail(row.name, 16), 17) +
			padRight(truncateTail(row.target, 17), 18) +
			truncateTail(row.detail, maxInt(8, width-39))
		if m.concept == conceptFlowDiagnose && m.depth == 1 && i == m.flowFocus {
			line = focusStyle.Render(padRight(line, maxInt(1, width-4)))
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n" + headerStyle.Render("selected meaning") + "\n")
	idx := clampIndex(m.flowFocus, len(diagnoseDrillChoices))
	if len(diagnoseDrillChoices) > 0 {
		row := diagnoseDrillChoices[idx]
		b.WriteString(truncateTail(row.target+": "+row.detail, maxInt(12, width-4)))
	}
	return boxed(" Level 2: route / provider detail ", strings.TrimRight(b.String(), "\n"), borderWarn, width)
}

func (m previewModel) renderDiagnoseFixActions(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("ACTION", 18)+padRight("WHERE", 18)+"DETAIL") + "\n")
	for i, row := range diagnoseFixActions {
		line := padRight(truncateTail(row.name, 17), 18) +
			padRight(truncateTail(row.owner, 17), 18) +
			truncateTail(row.detail, maxInt(8, width-40))
		if m.concept == conceptFlowDiagnose && m.depth >= 2 && i == m.flowFocus {
			line = focusStyle.Render(padRight(line, maxInt(1, width-4)))
		}
		b.WriteString(line + "\n")
	}
	b.WriteString("\n" + dimStyle.Render("Level 3 is the last drill-down level; saving or external action would return to Dashboard."))
	return boxed(" Level 3: fix choices ", strings.TrimRight(b.String(), "\n"), borderErr, width)
}

func (m previewModel) renderProgramAdvice(width int) string {
	lines := []string{
		headerStyle.Render("Program comment"),
		lvlErrStyle.Render("Most likely cause: v2rayN provider is configured but its local proxy port is closed."),
		"",
		headerStyle.Render("Recommended action"),
		"Open v2rayN and start the profile that exposes SOCKS 127.0.0.1:10808.",
		"",
		headerStyle.Render("Alternative inside this app"),
		"Edit route group 'AI / dev sites' and change target to direct or another provider.",
	}
	for i := range lines {
		lines[i] = truncateTail(lines[i], maxInt(12, width-4))
	}
	return boxed(" Advice ", strings.Join(lines, "\n"), borderErr, width)
}

func (m previewModel) renderPolicyOverview(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("GROUP", 20)+padRight("TARGET", 18)+padRight("SCOPE", 12)+"STATE") + "\n")
	for i, r := range policyOverviewRows {
		state := dimStyle.Render(r.state)
		switch r.state {
		case "on":
			state = stStyleOK.Render("on")
		case "broken":
			state = lvlErrStyle.Render("broken")
		case "draft":
			state = lvlWarnStyle.Render("draft")
		}
		line := padRight(truncateTail(r.group, 19), 20) +
			padRight(truncateTail(r.target, 17), 18) +
			padRight(r.scope, 12) +
			truncateTail(state, maxInt(8, width-52))
		if m.concept == conceptFlowEdit && m.depth == 0 && i == m.flowFocus {
			line = focusStyle.Render(padRight(line, maxInt(1, width-4)))
		} else if m.concept != conceptFlowEdit && i == 2 {
			line = focusStyle.Render(padRight(line, maxInt(1, width-4)))
		}
		b.WriteString(line + "\n")
	}
	return boxed(" Policy overview ", strings.TrimRight(b.String(), "\n"), borderOK, width)
}

func (m previewModel) renderAddRouteWizard(width int) string {
	var lines []string
	lines = append(lines, headerStyle.Render("Add / change route"))
	for i, field := range addRouteFields {
		line := fieldLine(field.name, field.value, 12)
		if m.concept == conceptFlowEdit && m.depth == 1 && i == m.flowFocus {
			line = focusStyle.Render(padRight(line, maxInt(1, width-4)))
		}
		lines = append(lines, line)
	}
	lines = append(lines,
		"",
		headerStyle.Render("review sentence"),
		"*.example.ai will use Karing when office profile is active.",
		"If Karing is frozen, this route is marked degraded but sing-box remains owner.",
	)
	for i := range lines {
		lines[i] = truncateTail(lines[i], maxInt(12, width-4))
	}
	return boxed(" Route edit form ", strings.Join(lines, "\n"), borderOK, width)
}

func (m previewModel) renderImpactReview(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("BEFORE", 24)+padRight("AFTER", 24)+"IMPACT") + "\n")
	rows := []struct {
		before string
		after  string
		impact string
	}{
		{"ai.example.net -> v2rayN", "ai.example.net -> Karing", "fixes closed port if Karing is up"},
		{"chrome.exe draft ignored", "chrome.exe still draft", "no surprise app-wide change"},
		{"default -> direct", "default -> direct", "unmatched traffic unchanged"},
		{"DNS default", "DNS default", "DNS behavior unchanged"},
	}
	for _, r := range rows {
		b.WriteString(
			padRight(truncateTail(r.before, 23), 24) +
				padRight(truncateTail(r.after, 23), 24) +
				truncateTail(r.impact, maxInt(8, width-52)) + "\n")
	}
	return boxed(" Impact review ", strings.TrimRight(b.String(), "\n"), borderWarn, width)
}

func (m previewModel) renderPolicyGuardrails(width int) string {
	var lines []string
	lines = append(lines, headerStyle.Render("Validation before save"))
	for i, row := range saveReviewActions {
		state := dimStyle.Render(row.state)
		switch row.state {
		case "done", "ready":
			state = stStyleOK.Render(row.state)
		case "warn":
			state = lvlWarnStyle.Render(row.state)
		}
		line := padRight(row.name, 16) + padRight(state, 10) + truncateTail(row.detail, maxInt(8, width-30))
		if m.concept == conceptFlowEdit && m.depth >= 2 && i == m.flowFocus {
			line = focusStyle.Render(padRight(line, maxInt(1, width-4)))
		}
		lines = append(lines, line)
	}
	lines = append(lines,
		"",
		stStyleOK.Render("* target client exists in office profile"),
		stStyleOK.Render("* no earlier rule shadows this domain suffix"),
		stStyleOK.Render("* sing-box remains the only TUN / DNS routing owner"),
		"",
		dimStyle.Render("Save writes policy, not raw sing-box JSON."),
	)
	for i := range lines {
		lines[i] = truncateTail(lines[i], maxInt(12, width-4))
	}
	return boxed(" Guardrails ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m previewModel) renderScenarioStack(width int) string {
	var b strings.Builder
	rows := []struct {
		name   string
		state  string
		effect string
	}{
		{"Corporate split tunnel", "on", "corp domains and private nets via Cisco"},
		{"LAN always direct", "on", "home, lab, printers bypass VPN clients"},
		{"Proxy-only apps", "draft", "Chrome/curl can use Karing after enable"},
		{"Block distractions", "off", "deny list is available but inactive"},
	}
	for i, r := range rows {
		state := dimStyle.Render(r.state)
		if r.state == "on" {
			state = stStyleOK.Render("on")
		}
		if r.state == "draft" {
			state = lvlWarnStyle.Render("draft")
		}
		line := padRight(state, 8) + truncateTail(r.name, maxInt(8, width-30)) + dimStyle.Render("  "+truncateTail(r.effect, maxInt(8, width-32)))
		if i == 0 && (m.concept == conceptSynthesisCommand || m.concept == conceptSynthesisWorkbench) {
			line = focusStyle.Render(padRight(line, maxInt(1, width-4)))
		}
		b.WriteString(line + "\n")
	}
	return boxed(" Scenario layer ", strings.TrimRight(b.String(), "\n"), borderOK, width)
}

func (m previewModel) renderClientRouteMatrix(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("TARGET", 18)+padRight("TYPE", 12)+padRight("HEALTH", 13)+"USED BY") + "\n")
	rows := []struct {
		target string
		typ    string
		health string
		usedBy string
	}{
		{"direct", "built-in", "ok", "LAN, fallback"},
		{"acme-anyconnect", "tunnel", "ok", "corp scenario"},
		{"ov-work", "tunnel", "waiting", "dev internal"},
		{"v2rayn-local", "proxy", "down", "AI domains"},
		{"karing-sg", "proxy", "frozen", "draft apps"},
	}
	for _, r := range rows {
		health := stateLabel(r.health)
		if r.health == "ok" {
			health = stStyleOK.Render("* ok")
		}
		line := padRight(truncateTail(r.target, 17), 18) +
			padRight(r.typ, 12) +
			padRight(health, 13) +
			truncateTail(r.usedBy, maxInt(8, width-47))
		b.WriteString(line + "\n")
	}
	return boxed(" Route targets ", strings.TrimRight(b.String(), "\n"), borderWarn, width)
}

func (m previewModel) renderRouteDecisionMap(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("ORDER", 8)+padRight("TRAFFIC", 30)+padRight("DECISION", 24)+"STATUS") + "\n")
	rows := []struct {
		order    string
		traffic  string
		decision string
		status   string
	}{
		{"1", "ads / tracker domains", "block", "off"},
		{"2", "LAN and lab networks", "direct", "ok"},
		{"3", "corp.example.com", "Cisco AnyConnect", "ok"},
		{"4", "*.dev.internal", "OpenVPN work", "waiting"},
		{"5", "ai.example.net", "v2rayN proxy", "down"},
		{"6", "everything else", "direct fallback", "ok"},
	}
	for _, r := range rows {
		status := stateLabel(r.status)
		if r.status == "ok" {
			status = stStyleOK.Render("* ok")
		}
		if r.status == "off" {
			status = dimStyle.Render("- off")
		}
		b.WriteString(
			padRight(r.order, 8) +
				padRight(truncateTail(r.traffic, 29), 30) +
				padRight(truncateTail(r.decision, 23), 24) +
				truncateTail(status, maxInt(8, width-66)) + "\n")
	}
	b.WriteString("\n" + dimStyle.Render(truncateTail("Read as first-match-wins, but exposed as human priority instead of YAML order.", maxInt(20, width-4))))
	return boxed(" Route decision map ", strings.TrimRight(b.String(), "\n"), borderOK, width)
}

func (m previewModel) renderClientHealthRail(width int) string {
	var b strings.Builder
	for _, c := range previewClients {
		if c.name == "sing-box" {
			continue
		}
		line := padRight(stateLabel(c.state), 13) +
			clientColStyle.Render(padRight(truncateTail(c.name, 17), 18)) +
			padRight(c.runBy, 16) +
			truncateTail(c.lastSignal, maxInt(8, width-51))
		b.WriteString(line + "\n")
	}
	return boxed(" Client health ", strings.TrimRight(b.String(), "\n"), borderWarn, width)
}

func (m previewModel) renderRuleStudioMini(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("GROUP", 10)+padRight("MATCH", 28)+padRight("OUTBOUND", 18)+"STATE") + "\n")
	limit := 6
	if len(routingRuleMocks) < limit {
		limit = len(routingRuleMocks)
	}
	for i, r := range routingRuleMocks[:limit] {
		state := r.status
		switch r.status {
		case "ok":
			state = stStyleOK.Render("* ok")
		case "warn":
			state = lvlWarnStyle.Render("! warn")
		case "check":
			state = lvlWarnStyle.Render("? check")
		case "off":
			state = dimStyle.Render("- off")
		}
		line := padRight(r.group, 10) +
			padRight(truncateTail(r.match, 27), 28) +
			padRight(truncateTail(r.outbound, 17), 18) +
			truncateTail(state, maxInt(8, width-60))
		if i == 0 && m.concept == conceptSynthesisWorkbench {
			line = focusStyle.Render(padRight(line, maxInt(1, width-4)))
		}
		b.WriteString(line + "\n")
	}
	return boxed(" Rule studio compact ", strings.TrimRight(b.String(), "\n"), borderDim, width)
}

func (m previewModel) renderRuntimeMeaningPanel(width int) string {
	lines := []string{
		headerStyle.Render("Current interpretation"),
		"sing-box remains the only TUN/DNS/default-route owner.",
		"Corporate resources use Cisco when its adapter is up.",
		"OpenVPN and proxy targets stay visible as degraded route targets.",
		"Draft Karing app routes are explained but not applied.",
		"",
		headerStyle.Render("No raw YAML"),
		"Lower layers show exact conditions, not serialized config text.",
	}
	for i := range lines {
		lines[i] = truncateTail(lines[i], maxInt(12, width-4))
	}
	return boxed(" Runtime meaning ", strings.Join(lines, "\n"), borderDim, width)
}

func (m previewModel) renderSelectedClientCompact(width int) string {
	c := previewClients[m.focus]
	lines := []string{
		clientColStyle.Render(c.name) + "  " + stateLabel(c.state),
		"",
		fieldLine("type", c.runBy, 10),
		fieldLine("signal", truncateTail(c.probe+" / "+c.source, maxInt(8, width-16)), 10),
		fieldLine("routes", truncateTail(c.route, maxInt(8, width-16)), 10),
		fieldLine("action", truncateTail(c.action, maxInt(8, width-16)), 10),
	}
	return boxed(" Focused Client ", strings.Join(lines, "\n"), stateBorder(c.state), width)
}

func (m previewModel) renderStatusTable(width int) string {
	cols := []statusCol{
		{name: "PROFILE", value: stStyleOK.Render("office"), width: 14},
		{name: "CONFIG", value: lvlInfoStyle.Render("auto"), width: 12},
		{name: "STACK", value: m.animatedState("restarting"), width: 18},
		{name: "WATCH", value: stStyleOK.Render("5/5 observed"), width: 18},
		{name: "DOCTOR", value: lvlErrStyle.Render("2 findings"), width: 16},
		{name: "TIME", value: dimStyle.Render(m.now.Format("15:04:05")), width: 12},
	}
	return renderStatusColumns(cols, width, lipgloss.Color("#121820"))
}

func (m previewModel) renderStatusForm(width int) string {
	cells := []string{
		statusField("profile", stStyleOK.Render("office"), 18),
		statusField("config", lvlInfoStyle.Render("auto"), 16),
		statusField("stack", m.animatedState("restarting"), 22),
		statusField("watch", stStyleOK.Render("5 observed"), 20),
		statusField("doctor", lvlErrStyle.Render("2 findings"), 18),
	}
	line := strings.Join(cells, " ")
	return lipgloss.NewStyle().
		Width(width).
		Background(lipgloss.Color("#161616")).
		Render(padRight(" "+clampVisibleWidth(line, maxInt(1, width-2)), width))
}

func (m previewModel) renderStatusLedger(width int) string {
	cols := []statusCol{
		{name: "ROUTING", value: stStyleOK.Render("TUN owner ok"), width: 18},
		{name: "SING-BOX", value: m.animatedState("restarting"), width: 18},
		{name: "CLIENTS", value: lvlErrStyle.Render("1 frozen / 1 down"), width: 22},
		{name: "GENERATED", value: stStyleOK.Render("effective.json"), width: 20},
		{name: "UPTIME", value: dimStyle.Render("00:18:42"), width: 14},
	}
	return renderStatusColumns(cols, width, lipgloss.Color("#18140F"))
}

func (m previewModel) renderClientCards(width int, compact bool) string {
	cardWidth := 24
	if compact {
		cardWidth = 22
	}
	gap := 1
	cards := make([]string, 0, len(previewClients))
	for i, c := range previewClients {
		cards = append(cards, m.renderClientCard(c, i == m.focus && !m.isFlowConcept(), cardWidth, compact))
	}

	perRow := maxInt(1, (width+gap)/(cardWidth+gap))
	if perRow >= len(cards) {
		return lipgloss.JoinHorizontal(lipgloss.Top, intersperseStrings(cards, strings.Repeat(" ", gap))...)
	}

	rowCount := 2
	perRow = (len(cards) + rowCount - 1) / rowCount
	rowWidth := perRow*cardWidth + (perRow-1)*gap
	if rowWidth > width {
		perRow = maxInt(1, (width+gap)/(cardWidth+gap))
	}

	rows := make([]string, 0, (len(cards)+perRow-1)/perRow)
	for start := 0; start < len(cards); start += perRow {
		end := start + perRow
		if end > len(cards) {
			end = len(cards)
		}
		rows = append(rows, lipgloss.JoinHorizontal(lipgloss.Top, intersperseStrings(cards[start:end], strings.Repeat(" ", gap))...))
	}
	return lipgloss.JoinVertical(lipgloss.Left, rows...)
}

func (m previewModel) renderClientCard(c previewClient, focused bool, width int, _ bool) string {
	cursor := " "
	if focused {
		cursor = ">"
	}
	lines := []string{
		cursor + " " + dimStyle.Render(truncateTail(c.name, width-6)),
		dimStyle.Render("  run   ") + m.animatedState(c.state),
		dimStyle.Render("  watch ") + watchStateLabel(c.watchState),
	}
	if focused {
		style := m.clientFocusStyle()
		for i := range lines {
			lines[i] = style.Render(padRight(lines[i], width-4))
		}
	}
	border := stateBorder(c.state)
	return boxed("", strings.Join(lines, "\n"), border, width)
}

func (m previewModel) renderInspectorMain(width int, detailTitle string) string {
	if width < 112 {
		return lipgloss.JoinVertical(lipgloss.Left,
			m.renderSelectedClientDetail(width, detailTitle),
			m.renderActionsPanel(width),
			m.renderSystemInventory(width),
		)
	}
	leftW := (width * 55) / 100
	rightW := width - leftW - 2
	return lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(leftW).Render(m.renderSelectedClientDetail(leftW, detailTitle)),
		"  ",
		lipgloss.NewStyle().Width(rightW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderActionsPanel(rightW),
			m.renderSystemInventory(rightW),
		)),
	)
}

func (m previewModel) renderSheetMain(width int) string {
	if width < 118 {
		return lipgloss.JoinVertical(lipgloss.Left,
			m.renderSelectedClientDetail(width, " Client inspector "),
			m.renderWatchSummary(width),
			m.renderPolicyPanel(width),
		)
	}
	leftW := width/2 - 1
	rightW := width - leftW - 2
	return lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(leftW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderWatchSummary(leftW),
			m.renderPolicyPanel(leftW),
		)),
		"  ",
		lipgloss.NewStyle().Width(rightW).Render(m.renderSelectedClientDetail(rightW, " Client inspector ")),
	)
}

func (m previewModel) renderRouteLensMain(width int) string {
	if width < 118 {
		return lipgloss.JoinVertical(lipgloss.Left,
			m.renderSelectedClientDetail(width, " Client inspector "),
			m.renderRouteImpact(width),
			m.renderPolicyPanel(width),
		)
	}
	leftW := (width * 45) / 100
	rightW := width - leftW - 2
	return lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(leftW).Render(m.renderSelectedClientDetail(leftW, " Client inspector ")),
		"  ",
		lipgloss.NewStyle().Width(rightW).Render(lipgloss.JoinVertical(lipgloss.Left,
			m.renderRouteImpact(rightW),
			m.renderPolicyPanel(rightW),
		)),
	)
}

func (m previewModel) renderSelectedClientDetail(width int, title string) string {
	c := previewClients[m.focus]
	lines := []string{
		clientColStyle.Render(c.name) + "  " + stateLabel(c.state),
		"",
		fieldLine("state", c.state, 12),
		fieldLine("run", c.runState, 12),
		fieldLine("watch", c.watchState, 12),
		fieldLine("startup", c.launcher+" / "+c.runBy, 12),
		fieldLine("Client", c.probe, 12),
		fieldLine("kind", c.kind, 12),
		fieldLine("source", c.source, 12),
		fieldLine("routes", c.route, 12),
		"",
		headerStyle.Render(padRight("PID", 10) + padRight("UPTIME", 12) + padRight("RESTARTS", 12) + "LAST SIGNAL"),
		padRight(c.pid, 10) + padRight(c.uptime, 12) + padRight(c.restarts, 12) + truncateTail(c.lastSignal, maxInt(10, width-38)),
		"",
		lvlWarnStyle.Render("next action"),
		truncateTail(c.action, maxInt(10, width-4)),
	}
	return boxed(title, strings.Join(lines, "\n"), borderDim, width)
}

func (m previewModel) renderActionsPanel(width int) string {
	var b strings.Builder
	for _, c := range previewClients {
		if c.state == "up" {
			continue
		}
		severity := lvlWarnStyle.Render("WARN")
		if c.state == "down" || c.state == "frozen" {
			severity = lvlErrStyle.Render("FIX ")
		}
		b.WriteString(padRight(severity, 7) + clientColStyle.Render(padRight(c.name, 18)) + truncateTail(c.action, maxInt(8, width-29)) + "\n")
	}
	return boxed(" Actions needed ", strings.TrimRight(b.String(), "\n"), borderErr, width)
}

func (m previewModel) renderClientMatrix(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("CLIENT", 18)+padRight("RUN", 11)+padRight("Client", 12)+padRight("TYPE", 16)+"SOURCE") + "\n")
	for i, c := range previewClients {
		line := clientColStyle.Render(padRight(c.name, 18)) +
			padRight(stateLabel(c.state), 11) +
			padRight(c.probe, 12) +
			padRight(c.runBy, 16) +
			dimStyle.Render(truncateTail(c.source, maxInt(8, width-61)))
		if i == m.focus {
			line = focusStyle.Render(padRight(line, maxInt(0, width-4)))
		}
		b.WriteString(line + "\n")
	}
	return boxed(" Client matrix ", strings.TrimRight(b.String(), "\n"), borderDim, width)
}

func (m previewModel) renderWatchSummary(width int) string {
	lines := []string{
		headerStyle.Render(padRight("OBSERVED", 14) + padRight("RUNNING", 14) + padRight("WAITING", 14) + "FAILED"),
		stStyleOK.Render(padRight("5", 14)) + stStyleOK.Render(padRight("1", 14)) + lvlWarnStyle.Render(padRight("2", 14)) + lvlErrStyle.Render("2"),
		"",
		headerStyle.Render("Client signals"),
		dimStyle.Render("process/tun, adapter, port"),
		"",
		headerStyle.Render("attention"),
		lvlWarnStyle.Render("sing-box restarting") + "  " + lvlErrStyle.Render("karing frozen") + "  " + lvlErrStyle.Render("v2rayn down"),
	}
	return boxed(" Watch summary ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m previewModel) renderRouteImpact(width int) string {
	selected := previewClients[m.focus]
	lines := []string{
		headerStyle.Render(padRight("ROUTE", 22) + padRight("OUTBOUND", 20) + "IMPACT"),
		padRight("default", 22) + padRight("direct", 20) + stStyleOK.Render("ok"),
		padRight("corp.example.com", 22) + padRight("via:acme-anyconnect", 20) + stStyleOK.Render("ok"),
		padRight("*.dev.internal", 22) + padRight("via:ov-work", 20) + lvlWarnStyle.Render("waiting for adapter"),
		padRight("ai.example.net", 22) + padRight("via:v2rayn-local", 20) + lvlErrStyle.Render("proxy closed"),
		padRight("streaming", 22) + padRight("via:karing-sg", 20) + lvlErrStyle.Render("Client frozen"),
		"",
		dimStyle.Render("selected client: ") + clientColStyle.Render(selected.name),
		dimStyle.Render("route owned by sing-box; client is only an underlay Client"),
	}
	return boxed(" Routing impact ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m previewModel) renderSystemInventory(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("STATE", 12)+padRight("SYSTEM Client", 20)+"CONFIG") + "\n")
	for _, r := range previewSystemClients {
		b.WriteString(padRight(stateLabel(r.state), 12) +
			clientColStyle.Render(padRight(r.name, 20)) +
			truncateTail(r.watch, maxInt(8, width-38)) + "\n")
		b.WriteString(dimStyle.Render("  "+truncateTail(r.signal, maxInt(8, width-4))) + "\n")
	}
	return boxed(" System VPN clients ", strings.TrimRight(b.String(), "\n"), borderDim, width)
}

func (m previewModel) renderPolicyPanel(width int) string {
	lines := []string{
		headerStyle.Render("single routing owner"),
		stStyleOK.Render("sing-box TUN owns route + DNS"),
		"",
		headerStyle.Render("config source"),
		lvlInfoStyle.Render("config_mode: auto") + dimStyle.Render(" -> generated effective.json"),
		"",
		headerStyle.Render("doctor summary"),
		lvlWarnStyle.Render("WARN ") + "OpenVPN adapter not visible",
		lvlErrStyle.Render("ERROR") + " Karing launch window exhausted",
	}
	return boxed(" Policy / doctor ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m previewModel) renderLogsPreview(width int) string {
	m.logView.SetContent(formatPreviewLogs(maxInt(20, width-4)))
	return boxed(" Logs ", m.logView.View(), borderDim, width)
}

func metricCell(name, value string, border color.Color, width int) string {
	body := headerStyle.Render(name) + "\n" + value
	return boxed("", body, border, width)
}

func renderStatusColumns(cols []statusCol, width int, bg color.Color) string {
	var header, values strings.Builder
	for i, col := range cols {
		if i > 0 {
			header.WriteString(" ")
			values.WriteString(" ")
		}
		header.WriteString(headerStyle.Render(padRight(col.name, col.width)))
		values.WriteString(padRight(col.value, col.width))
	}
	style := lipgloss.NewStyle().Width(width).Background(bg)
	return lipgloss.JoinVertical(lipgloss.Left,
		style.Render(padRight(" "+clampVisibleWidth(header.String(), maxInt(1, width-2)), width)),
		style.Render(padRight(" "+clampVisibleWidth(values.String(), maxInt(1, width-2)), width)),
	)
}

func statusField(name, value string, width int) string {
	return padRight(dimStyle.Render(name)+" "+value, width)
}

func statusPill(name, value string, tint color.Color) string {
	return lipgloss.NewStyle().
		Foreground(tint).
		Background(lipgloss.Color("#101010")).
		Padding(0, 1).
		Render(dimStyle.Render(name) + " " + value)
}

func joinAdaptive(width int, cells []string) string {
	total := 0
	for _, c := range cells {
		total += lipgloss.Width(strings.SplitN(c, "\n", 2)[0]) + 1
	}
	if total > width {
		return lipgloss.JoinVertical(lipgloss.Left, cells...)
	}
	return lipgloss.JoinHorizontal(lipgloss.Top, cells...)
}

func fieldLine(name, value string, labelWidth int) string {
	return dimStyle.Render(padRight(name, labelWidth)) + value
}

func (m previewModel) animatedState(state string) string {
	switch state {
	case "restarting":
		return stStyleWarn.Render(m.spin.View() + " " + state)
	case "frozen":
		return lvlErrStyle.Render(m.spin.View() + " " + state)
	default:
		return stateLabel(state)
	}
}

func (m previewModel) clientFocusStyle() lipgloss.Style {
	switch m.concept {
	case conceptSheet:
		return lipgloss.NewStyle().Background(lipgloss.Color("#173048"))
	case conceptRouteLens:
		return lipgloss.NewStyle().Background(lipgloss.Color("#3A2030"))
	default:
		return focusStyle
	}
}

func watchStateLabel(state string) string {
	switch state {
	case "observed":
		return stStyleOK.Render(state)
	case "unobserved":
		return lvlWarnStyle.Render(state)
	default:
		return dimStyle.Render(state)
	}
}

func stateLabel(state string) string {
	switch state {
	case "up", "running":
		return stStyleOK.Render("* " + state)
	case "present", "installed", "restarting":
		return stStyleWarn.Render("* " + state)
	case "down", "frozen", "missing":
		return stStyleErr.Render("* " + state)
	default:
		return dimStyle.Render("* " + state)
	}
}

func stateBorder(state string) color.Color {
	switch state {
	case "up", "running":
		return borderOK
	case "present", "installed", "restarting":
		return borderWarn
	case "down", "frozen", "missing":
		return borderErr
	default:
		return borderDim
	}
}

func intersperseStrings(items []string, sep string) []string {
	if len(items) < 2 {
		return items
	}
	out := make([]string, 0, len(items)*2-1)
	for i, item := range items {
		if i > 0 {
			out = append(out, sep)
		}
		out = append(out, item)
	}
	return out
}

func formatPreviewLogs(width int) string {
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("TIME", 10)+padRight("LVL", 8)+padRight("SRC", 10)+padRight("CLIENT", 18)+"MESSAGE") + "\n")
	for _, e := range previewLogs {
		level := e.level
		switch e.level {
		case "ERROR":
			level = lvlErrStyle.Render(e.level)
		case "WARN":
			level = lvlWarnStyle.Render(e.level)
		case "INFO":
			level = lvlInfoStyle.Render(e.level)
		}
		src := e.source
		switch e.source {
		case "singbox":
			src = srcSingBoxStyle.Render(e.source)
		case "sup":
			src = srcSupStyle.Render(e.source)
		case "activ":
			src = srcActStyle.Render(e.source)
		}
		line := padRight(e.time, 10) +
			padRight(level, 8) +
			padRight(src, 10) +
			clientColStyle.Render(padRight(e.client, 18)) +
			truncateTail(e.message, maxInt(8, width-46))
		b.WriteString(line + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func placeThree(width int, left, mid, right string) string {
	leftW := lipgloss.Width(left)
	midW := lipgloss.Width(mid)
	rightW := lipgloss.Width(right)
	gap := width - leftW - midW - rightW
	if gap < 2 {
		return left + "  " + mid + "  " + right
	}
	padL := gap / 2
	padR := gap - padL
	return left + strings.Repeat(" ", padL) + mid + strings.Repeat(" ", padR) + right
}

func clampIndex(idx, length int) int {
	if length <= 0 {
		return 0
	}
	if idx < 0 {
		return 0
	}
	if idx >= length {
		return length - 1
	}
	return idx
}

func previewTickEvery(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg { return previewTickMsg(t) })
}
