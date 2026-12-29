package ui

import (
	"fmt"
	"image/color"
	"strings"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

type dashboardRouteRow struct {
	label    string
	match    string
	outbound string
	state    string
	detail   string
}

func (m *model) resetFlow() {
	m.flowFocus = 0
	m.flowDepth = 0
	m.dashboardDetail = false
	m.clientActionExpanded = false
	m.bodyScroll = 0
	m.attentionActive = false
	m.blockFocus = 0
}

func (m *model) enterFlow() {
	if m.attentionActive {
		m.navigateToAttentionFocus()
		return
	}
	switch m.activeTab {
	case tabDashboard:
		m.dashboardDetail = true
		m.bodyScroll = 0
	case tabRouting, tabConflicts:
		if m.flowDepth < 2 {
			m.flowDepth++
			m.flowFocus = 0
			m.bodyScroll = 0
		}
	case tabLenses:
		// Enter is reserved for open/drill; expand/collapse moved to Space
		// (toggleExpandFocused). No deeper drill on the tree yet → no-op.
	case tabConnections, tabControl, tabSysProxy:
		// Flat inspection surfaces have no drill-down. Do not create an
		// invisible depth that consumes the next Back key.
	}
}

func (m *model) backFlow() {
	if m.attentionActive {
		m.attentionActive = false
		return
	}
	if m.activeTab == tabDashboard && m.dashboardDetail {
		m.dashboardDetail = false
		m.clientActionExpanded = false
		m.bodyScroll = 0
		return
	}
	if m.flowDepth > 0 {
		m.flowDepth--
		m.flowFocus = 0
		m.bodyScroll = 0
		return
	}
	if m.activeTab != tabDashboard {
		m.activeTab = tabDashboard
		m.flowFocus = 0
	}
}

func (m *model) moveFlowFocus(delta int) {
	n := m.flowSelectionCount()
	if n <= 0 {
		return
	}
	m.flowFocus = (m.flowFocus + delta + n) % n
}

// toggleExpandFocused expands/collapses the focused disclosure row. Bound to
// Space ("раскрытие списка" everywhere); Enter stays reserved for open/drill.
func (m *model) toggleExpandFocused() {
	if m.popup != nil {
		return
	}
	if m.activeTab == tabDashboard && m.dashboardDetail {
		m.toggleClientInspectorAction()
		return
	}
	if m.activeTab == tabLenses && m.blockFocus == lensBlkTree {
		m.toggleLensCollapse()
	}
}

// moveActiveRow moves the row cursor WITHIN the active block. On the Lenses tab
// it dispatches by block (tree cursor vs log scroll); on every other tab it
// preserves the prior popup -> attention -> flow -> stack-card chain unchanged.
func (m *model) moveActiveRow(delta int) {
	if m.popup != nil {
		m.popup.moveSel(delta)
		return
	}
	if m.activeTab == tabLenses {
		if m.blockFocus == lensBlkLogs {
			if delta < 0 {
				m.logView.ScrollUp(1)
			} else {
				m.logView.ScrollDown(1)
			}
			return
		}
		m.moveFlowFocus(delta) // lensBlkTree
		return
	}
	if m.attentionActive {
		m.moveAttentionFocus(delta)
		return
	}
	if m.flowSelectionCount() > 0 {
		m.moveFlowFocus(delta)
		return
	}
	if n := m.stackItemCount(); n > 0 {
		m.focusIdx = (m.focusIdx + delta + n) % n
		m.clientActionExpanded = false
	}
}

// toggleAttentionFocus enters or leaves the Dashboard "Actions needed" focus
// mode. No-op when there is nothing actionable, so [a] never traps focus on an
// empty list.
func (m *model) toggleAttentionFocus() {
	items := m.actionableAttentionItems()
	if len(items) == 0 {
		m.attentionActive = false
		return
	}
	if m.dashboardDetail {
		m.dashboardDetail = false
		m.clientActionExpanded = false
		m.bodyScroll = 0
	}
	m.attentionActive = !m.attentionActive
	if m.attentionActive && (m.attentionIdx < 0 || m.attentionIdx >= len(items)) {
		m.attentionIdx = 0
	}
}

// moveAttentionFocus cycles the selected row in the Actions-needed list.
func (m *model) moveAttentionFocus(delta int) {
	n := len(m.actionableAttentionItems())
	if n <= 0 {
		m.attentionActive = false
		return
	}
	m.attentionIdx = (m.attentionIdx + delta + n) % n
}

// navigateToAttentionFocus realizes the symptom->object->action edge: it jumps
// to the focused item's destination tab and, when the item names a client,
// preselects that client's stack card. It only sets state (no tea.Cmd) to
// match enterFlow's existing direct-tab-switch behaviour; periodic tickers
// refresh the destination tab's snapshot.
func (m *model) navigateToAttentionFocus() {
	items := m.actionableAttentionItems()
	if len(items) == 0 {
		m.attentionActive = false
		return
	}
	it := items[clampInt(m.attentionIdx, 0, len(items)-1)]
	m.attentionActive = false
	m.bodyScroll = 0
	if it.navClient != "" {
		if idx, ok := m.clientCardIndex(it.navClient); ok {
			m.focusIdx = idx
		}
	}
	if it.navTab != m.activeTab {
		m.activeTab = it.navTab
		m.flowFocus = 0
		m.flowDepth = 0
	}
}

// clientCardIndex returns the stack-card focusIdx for a client name. Card 0 is
// always the sing-box card, so client i maps to focusIdx i+1.
func (m model) clientCardIndex(name string) (int, bool) {
	for i, c := range m.clients {
		if c.Name == name {
			return i + 1, true
		}
	}
	return 0, false
}

func (m model) flowSelectionCount() int {
	switch m.activeTab {
	case tabDashboard:
		return 0
	case tabRouting:
		switch m.flowDepth {
		case 0:
			return maxInt(1, len(m.diagnoseRows()))
		case 1:
			return 4
		default:
			return maxInt(1, len(m.diagnoseActions()))
		}
	case tabConflicts:
		switch m.flowDepth {
		case 0:
			return maxInt(1, len(m.routingPolicyRows()))
		case 1:
			return len(routeEditFields())
		default:
			return len(routeReviewActions())
		}
	case tabControl:
		return 0
	case tabConnections:
		return 0
	case tabLenses:
		return len(hybridVisibleRows(m.hybridTreeNodes(), m.lensVS()))
	}
	return 0
}

func (m model) renderDashboardTab(width int) string {
	if m.dashboardDetail {
		return m.renderTabWithLogs(width, []string{
			m.renderDashboardStatusTable(width),
			m.renderFocusedStackDetail(width),
		})
	}
	parts := []string{
		m.renderDashboardStatusTable(width),
	}
	if len(m.startupAlerts) > 0 {
		parts = append(parts, m.renderStartupAlerts(width))
	}
	parts = append(parts, m.renderFlowBreadcrumb(width))
	// One-glance egress health: green identity line when reaching out, red
	// "FAIL — <cause> (<fix>)" when recent outbound failures cluster. Sits high
	// so "can my apps reach the internet" is answered before the stack cards.
	parts = append(parts, m.egressHealthLine(width))
	// Direct (unmanaged) egress: the machine property behind opaque per-app
	// DNS timeouts in apps that ignore HTTP(S)_PROXY (B114/pxpipe class).
	// Rendered only when the direct canary probe is enabled and has reported.
	if line := renderDirectEgressLine(m.directEgress, width); line != "" {
		parts = append(parts, line)
	}
	// Underlay condition: a proxy client can keep its port open while its core
	// leaks threads/handles and starts refusing upstream connections. Quiet
	// while healthy; see internal/ui/underlay.go.
	if line := m.renderUnderlayHealthLine(width); line != "" {
		parts = append(parts, line)
	}
	if len(m.clients) == 0 {
		parts = append(parts, m.renderNoClientsHint(width))
	}
	if width >= 167 {
		leftW := (width * 48) / 100
		rightW := width - leftW - 2
		left := m.renderStackCards(leftW)
		parts = append(parts, renderTwoColumns(width, leftW,
			left,
			m.renderDashboardActionsColumn(rightW, renderedLineCount(left)),
		))
	} else {
		// Narrow stacked layout: natural height, no anchoring (fillRows < 0).
		parts = append(parts, m.renderStackCards(width), m.renderDashboardActionsColumn(width, -1))
	}
	if m.shouldRenderSystemClients() {
		parts = append(parts, m.renderSystemClientsBox(width))
	}
	return m.renderTabWithLogs(width, parts)
}

// renderActionsNeededNav renders the full attention queue (warn+) as the
// Dashboard right-hand block (the slot the old Routing map used): one INFO line
// per item, navigable with [a] then up/down, and [enter] drilling into the
// item's destination tab. The focused row also shows its CTA alias and where
// Enter leads, so the user can read symptom -> action -> destination in one
// place. Returns "" when nothing is actionable (the caller then shows the next
// step or a healthy placeholder). The single-line primary CTA stays in the
// header chip; this block is the full list the audit asked for (UX.6).
func (m model) renderActionsNeededNav(width int) string {
	return m.actionsNeededBox(width, 0)
}

// actionsNeededBox renders the Actions needed list. bodyRows>0 forces a fixed
// box-body height (pad with blanks / clip overflow, hint pinned at the bottom)
// so the Dashboard block has a stable height; bodyRows<=0 sizes to content
// (used by tests and any natural-height caller).
func (m model) actionsNeededBox(width, bodyRows int) string {
	items := m.actionableAttentionItems()
	if len(items) == 0 {
		return ""
	}
	const maxRows = 6
	focusedIdx := clampInt(m.attentionIdx, 0, len(items)-1)
	start := 0
	if m.attentionActive && focusedIdx >= maxRows {
		start = focusedIdx
	}
	border := borderWarn
	for _, it := range items {
		if it.level >= cfgLevelError {
			border = borderErr
			break
		}
	}
	lines := make([]string, 0, len(items)+3)
	if start > 0 {
		lines = append(lines, dimStyle.Render(fmt.Sprintf("  ↑ %d earlier", start)))
	}
	end := minInt(len(items), start+maxRows)
	for i := start; i < end; i++ {
		it := items[i]
		prefix := "! "
		style := lvlWarnStyle
		if it.level >= cfgLevelError {
			prefix = "✗ "
			style = lvlErrStyle
		}
		info := it.info
		if info == "" {
			info = it.text
		}
		plain := prefix + it.target + ": " + info
		focused := m.attentionActive && i == focusedIdx
		if focused {
			lines = append(lines, selectedLine(true, truncateTail(plain, maxInt(16, width-8)), width))
			cta := "    → " + it.alias + "   (go: " + dashboardFlowName(it.navTab) + ")"
			lines = append(lines, dimStyle.Render(truncateTail(cta, maxInt(16, width-6))))
		} else {
			lines = append(lines, style.Render(truncateTail(plain, maxInt(16, width-6))))
		}
	}
	if end < len(items) {
		lines = append(lines, dimStyle.Render(fmt.Sprintf("  ↓ %d more", len(items)-end)))
	}
	hint := "[a] focus actions   then [↑/↓] select   [enter] go to fix"
	if m.attentionActive {
		hint = "[↑/↓] select   [enter] go to fix   [b] leave"
	}
	lines = append(lines, "", dimStyle.Render(hint))
	if bodyRows > 0 {
		lines = fitBodyRows(lines, bodyRows, true)
	}
	body := strings.Join(lines, "\n")
	title := fmt.Sprintf(" Actions needed (%d) ", len(items))
	if m.attentionActive {
		title = fmt.Sprintf(" Actions needed (%d/%d) ", focusedIdx+1, len(items))
	}
	if width < 60 {
		return strings.TrimSpace(title) + "\n" + body
	}
	return boxed(title, body, border, width)
}

// fitBodyRows pads with blank lines or clips a slice of body lines to exactly
// target rows. With pinLast the final line (e.g. the key hint) stays at the
// bottom and padding/clipping happens above it.
func fitBodyRows(lines []string, target int, pinLast bool) []string {
	if target <= 0 {
		return lines
	}
	if !pinLast {
		if len(lines) > target {
			lines = lines[:target]
		}
		for len(lines) < target {
			lines = append(lines, "")
		}
		return lines
	}
	if len(lines) == 0 {
		return make([]string, target)
	}
	last := lines[len(lines)-1]
	rest := lines[:len(lines)-1]
	if len(rest) > target-1 {
		rest = rest[:target-1]
	}
	for len(rest) < target-1 {
		rest = append(rest, "")
	}
	return append(rest, last)
}

// dashboardActionsRows is the fixed box height (total, incl. borders) of the
// Dashboard Actions block: 9 rows on a large screen, shrinking on smaller ones
// so the logs below keep room. Bottom of the block thus tracks the top of the
// logs block.
func (m model) dashboardActionsRows() int {
	h := m.height / 4
	if h > 9 {
		h = 9
	}
	if h < 5 {
		h = 5
	}
	return h
}

// ---- Lenses tab (tabLenses): live system tree by lens -----------------------

func (m model) lensVS() hybridViewState {
	return hybridViewState{
		focus:        m.flowFocus,
		collapsed:    m.lensCollapsed,
		problemsOnly: m.lensProblemsOnly,
		lens:         m.lensIndex,
		activeBlock:  m.blockFocus,
	}
}

// lensFocusFirstProblem parks the tree cursor on the first warn+ row so the
// tab opens on what is broken, not on the (healthy) sing-box owner.
func (m model) lensFocusFirstProblem() model {
	rows := hybridVisibleRows(m.hybridTreeNodes(), m.lensVS())
	m.flowFocus = 0
	for i, r := range rows {
		if r.node.level >= cfgLevelWarn {
			m.flowFocus = i
			break
		}
	}
	return m
}

func (m *model) toggleLensCollapse() {
	rows := hybridVisibleRows(m.hybridTreeNodes(), m.lensVS())
	if len(rows) == 0 {
		return
	}
	r := rows[flowClampIndex(m.flowFocus, len(rows))]
	if !r.hasKids {
		return
	}
	if m.lensCollapsed == nil {
		m.lensCollapsed = map[string]bool{}
	}
	m.lensCollapsed[r.node.id] = !m.lensCollapsed[r.node.id]
}

func (m model) renderLensesTab(width int) string {
	parts := []string{
		m.renderTabContext(width),
		renderHybridLensesCore(m.hybridTreeNodes(), m.lensVS(), width),
	}
	return m.renderTabWithLogs(width, parts)
}

func (m model) renderDiagnoseTab(width int) string {
	parts := m.secondaryTabPrelude(width)
	switch m.flowDepth {
	case 0:
		parts = append(parts, m.renderTraceURLBox(width))
		if width >= 116 {
			leftW := (width * 52) / 100
			rightW := width - leftW - 2
			parts = append(parts, renderTwoColumns(width, leftW,
				m.renderDiagnoseTrace(leftW),
				m.renderDiagnosticAdvice(rightW),
			))
		} else {
			parts = append(parts, m.renderDiagnoseTrace(width), m.renderDiagnosticAdvice(width))
		}
		parts = append(parts, m.renderStackFlow(width))
	case 1:
		if width >= 116 {
			leftW := (width * 52) / 100
			rightW := width - leftW - 2
			parts = append(parts, renderTwoColumns(width, leftW,
				m.renderDiagnoseDrilldown(leftW),
				m.renderInspectorSide(rightW),
			))
		} else {
			parts = append(parts, m.renderDiagnoseDrilldown(width), m.renderInspectorSide(width))
		}
	default:
		if width >= 116 {
			leftW := (width * 48) / 100
			rightW := width - leftW - 2
			parts = append(parts, renderTwoColumns(width, leftW,
				m.renderDiagnoseActions(leftW),
				m.renderConflictsTab(rightW),
			))
		} else {
			parts = append(parts, m.renderDiagnoseActions(width), m.renderConflictsTab(width))
		}
	}
	return m.renderTabWithLogs(width, parts)
}

func (m model) renderEditRoutesTab(width int) string {
	parts := m.secondaryTabPrelude(width)
	switch m.flowDepth {
	case 0:
		if width >= 116 {
			leftW := (width * 54) / 100
			rightW := width - leftW - 2
			parts = append(parts, renderTwoColumns(width, leftW,
				m.renderPolicyOverview(leftW),
				m.renderRouteTargets(rightW),
			))
		} else {
			parts = append(parts, m.renderPolicyOverview(width), m.renderRouteTargets(width))
		}
		parts = append(parts, m.renderConflictsTab(width))
	case 1:
		if width >= 116 {
			leftW := (width * 48) / 100
			rightW := width - leftW - 2
			parts = append(parts, renderTwoColumns(width, leftW,
				m.renderRouteEditWizard(leftW),
				m.renderRoutingRules(rightW),
			))
		} else {
			parts = append(parts, m.renderRouteEditWizard(width), m.renderRoutingRules(width))
		}
	default:
		if width >= 116 {
			leftW := (width * 48) / 100
			rightW := width - leftW - 2
			parts = append(parts, renderTwoColumns(width, leftW,
				m.renderRouteReview(leftW),
				m.renderRoutingPolicy(rightW),
			))
		} else {
			parts = append(parts, m.renderRouteReview(width), m.renderRoutingPolicy(width))
		}
		parts = append(parts, m.renderDNSPolicy(width))
		if ov := m.renderOverridesBox(width); ov != "" {
			parts = append(parts, ov)
		}
	}
	return m.renderTabWithLogs(width, parts)
}

// Connections shows observed traffic and failures. Configuration tables
// belong to Edit routes; duplicating them here obscures the live signals.
func (m model) renderConnectionsTab(width int) string {
	parts := m.secondaryTabPrelude(width)
	parts = append(parts, m.renderLiveConnectionsPanel(width))
	// Symptom complement to Live connections: what FAILED to egress (host the app
	// could not reach + why). Always rendered (with a green healthy empty-state)
	// so it is discoverable before an outage and can be verified — same as the
	// sibling "Proxy handshake errors" panel on the System proxy tab.
	parts = append(parts, m.renderEgressFailures(width))
	// Managed egress surface (bridge, configured bypasses, WSL): who pilot
	// routes and who bypasses it. Empty string when nothing configured ->
	// tab stays compact.
	if mp := m.renderManagedEgress(width); mp != "" {
		parts = append(parts, mp)
	}
	// Trace URL panel intentionally NOT rendered here — the trace input box
	// lives in Diagnose [2] (renderTraceURLBox) and the [t] hotkey unconditionally
	// switches to that tab. Showing a second Trace URL block here would be a
	// non-interactive dead duplicate. If we ever want trace history on this
	// tab, expose a separate read-only history panel — not the input control.
	if probe := m.renderProbeSnapshot(width); probe != "" {
		parts = append(parts, probe)
	}
	return m.renderTabWithLogs(width, parts)
}

func (m model) renderFlowBreadcrumb(width int) string {
	crumbs := []string{dashboardFlowName(m.activeTab)}
	switch m.activeTab {
	case tabRouting:
		if m.flowDepth >= 1 {
			crumbs = append(crumbs, "route/client detail")
		}
		if m.flowDepth >= 2 {
			crumbs = append(crumbs, "fix choice")
		}
	case tabConflicts:
		if m.flowDepth >= 1 {
			crumbs = append(crumbs, "change route")
		}
		if m.flowDepth >= 2 {
			crumbs = append(crumbs, "review")
		}
	case tabControl:
		crumbs = append(crumbs, "windows owner controls")
	}
	line := strings.Join(crumbs, " > ")
	return dimStyle.Render(padRight(clampVisibleWidth(line, width), width))
}

func dashboardFlowName(tab dashboardTab) string {
	switch tab {
	case tabRouting:
		return "Diagnose why a site does not open"
	case tabConflicts:
		return "Edit routing policy"
	case tabControl:
		return "Control Windows networking"
	case tabConnections:
		return "Inspect live connections and policy"
	case tabLenses:
		return "System lenses"
	case tabSysProxy:
		return "Moderate Windows system proxy"
	default:
		return "Dashboard"
	}
}

// renderDashboardActionsColumn fills the Dashboard right column (the slot the
// old "Routing map" used) with the navigable Actions needed list. When nothing
// is actionable it falls back to the info-level next step, then to a healthy
// placeholder, so the column is never blank.
func (m model) renderDashboardActionsColumn(width, fillRows int) string {
	// Anchored / fixed height ONLY in the wide two-column layout (fillRows >= 0):
	// the block grows to at least dashboardActionsRows() (9 at max screen) and up
	// to the stack-cards height, so its bottom meets the logs top with no gap. In
	// the narrow stacked layout (fillRows < 0) it uses its natural content height
	// — no padding, no anchoring — since there is no side column to align to.
	body := 0 // natural content height
	if fillRows >= 0 {
		total := m.dashboardActionsRows()
		if fillRows > total {
			total = fillRows
		}
		body = total - 2 // minus top/bottom border
	}
	if box := m.actionsNeededBox(width, body); box != "" {
		return box
	}
	// Healthy / next-step fallback.
	var lines []string
	if next, ok := m.nextStepAction(); ok {
		lines = []string{stStyleOK.Render("ok " + next.name + ": " + next.text)}
	} else {
		lines = []string{stStyleOK.Render("No action needed — system healthy.")}
	}
	if body > 0 {
		lines = fitBodyRows(lines, body, false)
	}
	return boxed(" Actions needed ", strings.Join(lines, "\n"), borderDim, width)
}

func (m model) renderTraceURLBox(width int) string {
	ti := m.traceInput
	ti.SetWidth(maxInt(20, width-12))
	// One title (was duplicated verbatim) + one hint + the input control.
	lines := []string{
		statusTitleStyle.Render("Can't open a website? Trace its URL."),
		dimStyle.Render("[t] focus input · [enter] run trace · [esc] leave · arrows inspect a route/client"),
		ti.View(),
	}
	if m.traceBusy {
		lines = append(lines, stStyleWarn.Render("queued: waiting for backend trace"))
	}
	if len(m.traceResult.Steps) > 0 {
		target := valueOrDash(m.traceResult.Target)
		if target == "—" && m.traceResult.URL != "" {
			target = m.traceResult.URL
		}
		// Scattered target/outbound/client field lines -> one metadata legend.
		meta := "target " + target
		if m.traceResult.Outbound != "" {
			meta += "  ·  outbound " + liveHumanOutbound(m.traceResult.Outbound)
		}
		if m.traceResult.Client != "" {
			meta += "  ·  client " + m.traceResult.Client
		}
		lines = append(lines, "", dimStyle.Render(truncateTail(meta, maxInt(16, width-4))))
		if d := traceDiagnosisLine(m.traceResult, width); d != "" {
			lines = append(lines, d)
		}
		lines = append(lines, headerStyle.Render(padRight("STEP", 16)+padRight("STATUS", 10)+"DETAIL"))
		for _, step := range m.traceResult.Steps {
			detail := step.Detail
			if step.Error != "" {
				detail = step.Error
			}
			line := padRight(step.Name, 16) +
				padRight(traceStepStatusLabel(step.Status), 10) +
				truncateTail(detail, maxInt(8, width-30))
			lines = append(lines, line)
		}
	}
	return boxed(" Trace URL ", strings.Join(lines, "\n"), traceURLBorder(m), width)
}

func (m model) renderDiagnoseTrace(width int) string {
	rows := m.diagnoseRows()
	if len(rows) == 0 {
		rows = []dashboardRouteRow{{label: "default", match: "all remaining traffic", outbound: liveHumanOutbound(m.defaultRoute()), state: "available", detail: "no explicit rules configured"}}
	}
	body := renderPolicyRows(rows, m.flowFocus, width, false)
	body += "\n" + dimStyle.Render("  [enter] inspect selected route")
	return boxed(" Trace path ", body, diagnoseBorder(rows), width)
}

const advNameW = 16 // "Advanced Wizard"

// renderDiagnosticAdvice separates the runtime diagnosis (INFO) from the next
// actions (CTA): a labelled runtime line, then an aligned NEXT ACTION / WHY
// table instead of "name: text" prose, then the probe signal demoted to a dim
// footnote.
func (m model) renderDiagnosticAdvice(width int) string {
	rt := m.routingRuntimeSummary()
	lines := []string{
		headerStyle.Render("runtime"),
		wrapPanelText(rt.detail, width),
		"",
	}
	if actions := m.actionsNeeded(); len(actions) > 0 {
		lines = append(lines, headerStyle.Render(padRight("NEXT ACTION", advNameW)+"WHY"))
		for _, a := range actions {
			detail := strings.Split(wrapPanelText(a.text, width-advNameW), "\n")
			lines = append(lines, padRight(truncateTail(a.name, advNameW-1), advNameW)+detail[0])
			for _, continuation := range detail[1:] {
				lines = append(lines, strings.Repeat(" ", advNameW)+continuation)
			}
		}
	} else {
		lines = append(lines, stStyleOK.Render("Configured clients do not currently require action."))
	}
	if findings := m.visibleProbeFindings(); len(findings) > 0 {
		lines = append(lines, "", dimStyle.Render(truncateTail("probe: "+findings[0].Field+" — "+findings[0].Message, maxInt(16, width-4))))
	}
	return boxed(" Advice ", strings.Join(lines, "\n"), diagnosticAdviceBorder(m), width)
}

func (m model) renderDiagnoseDrilldown(width int) string {
	rows := m.diagnoseRows()
	if len(rows) == 0 {
		return boxed(" Route/client detail ", dimStyle.Render("No configured route rows to inspect."), borderDim, width)
	}
	idx := flowClampIndex(m.flowFocus, len(rows))
	row := rows[idx]
	lines := []string{
		headerStyle.Render(row.label),
		"",
		detailFieldLine("match", row.match, 12),
		detailFieldLine("target", row.outbound, 12),
		detailFieldLine("status", row.state, 12),
		detailFieldLine("detail", row.detail, 12),
		"",
		headerStyle.Render("related client"),
	}
	if c, ok := m.clientByOutbound(row.outbound); ok {
		lines = append(lines,
			detailFieldLine("name", c.Name, 12),
			detailFieldLine("run_by/type", c.RunBy+"/"+c.Type, 12),
			detailFieldLine("watch", clientWatchLabel(c), 12),
			detailFieldLine("source", clientSourceStr(c), 12),
			detailFieldLine("action", clientNextAction(c, m.clientState[c.Name].kind), 12),
		)
	} else {
		lines = append(lines, dimStyle.Render("No VPN client is attached to this outbound."))
	}
	lines = append(lines, "", dimStyle.Render("[enter] fix choices   [b] back"))
	return boxed(" Route/client detail ", strings.Join(lines, "\n"), borderDim, width)
}

func (m model) renderDiagnoseActions(width int) string {
	actions := m.diagnoseActions()
	lines := []string{headerStyle.Render(padRight("ACTION", 22) + "WHEN TO USE")}
	for i, a := range actions {
		line := padRight(a.name, 22) + truncateTail(a.detail, maxInt(12, width-28))
		lines = append(lines, selectedLine(i == m.flowFocus, line, width))
	}
	return boxed(" Fix choices ", strings.Join(lines, "\n"), borderWarn, width)
}

// renderPolicyOverview splits the formerly-mixed policy table into two aligned
// sections in one box: routing rules (+ final fallback) answer "where does
// matched traffic go", DNS rules answer "which domains resolve via which
// server". The combined routingPolicyRows() index is preserved so the flow
// cursor still highlights the right row across both sections.
func (m model) renderPolicyOverview(width int) string {
	rows := m.routingPolicyRows()
	body := renderPolicyRows(rows, m.flowFocus, width, true)
	body += "\n\n" + dimStyle.Render("  [enter] change selected policy layer")
	return boxed(" Policy overview ", body, borderDim, width)
}

func (m model) renderRouteTargets(width int) string {
	lines := []string{headerStyle.Render(padRight("CLIENT", 22) + padRight("TYPE", 14) + "SIGNAL")}
	if width < 90 {
		lines = []string{headerStyle.Render("CLIENT / STATE"), dimStyle.Render("Mode and watched adapter/port below")}
	}
	for _, c := range m.clients {
		_, label := clientStateStyle(m.clientState[c.Name].kind)
		if width < 90 {
			lines = append(lines,
				clientNameStyle(c.Color).Render(truncateTail(c.Name, maxInt(1, width-8-len(label))))+"  |  "+label,
				wrapPanelText("  "+c.RunBy+"/"+c.Type+"  |  "+clientSourceStr(c), width))
			continue
		}
		line := clientNameStyle(c.Color).Render(padRight(truncateTail(c.Name, 21), 22)) +
			padRight(c.RunBy+"/"+c.Type, 14) +
			truncateTail(clientSourceStr(c)+" / "+label, maxInt(8, width-40))
		lines = append(lines, line)
	}
	if len(m.clients) == 0 {
		lines = append(lines, dimStyle.Render("No configured VPN clients in active profile."))
	}
	return boxed(" Route targets ", strings.Join(lines, "\n"), borderDim, width)
}

func (m model) renderRouteEditWizard(width int) string {
	fields := routeEditFields()
	lines := []string{headerStyle.Render(padRight("LAYER", 18) + "USER-LEVEL CHOICE")}
	for i, f := range fields {
		line := padRight(f.name, 18) + truncateTail(f.detail, maxInt(12, width-24))
		lines = append(lines, selectedLine(i == m.flowFocus, line, width))
	}
	lines = append(lines, "", dimStyle.Render("[r]/[m] opens Routing Setup Master; [w] opens Advanced Config Wizard."))
	return boxed(" Change route ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m model) renderRouteReview(width int) string {
	actions := routeReviewActions()
	lines := []string{headerStyle.Render(padRight("ACTION", 18) + "RESULT")}
	for i, a := range actions {
		line := padRight(a.name, 18) + truncateTail(a.detail, maxInt(12, width-24))
		lines = append(lines, selectedLine(i == m.flowFocus, line, width))
	}
	if m.cfg != nil && m.cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		lines = append(lines, "", lvlWarnStyle.Render("manual mode: routing is owned by the external sing-box JSON."))
	}
	return boxed(" Review change ", strings.Join(lines, "\n"), borderWarn, width)
}

func (m model) diagnoseRows() []dashboardRouteRow {
	m.ensureRuntimeState()
	if m.derived.diagnoseRowsOK {
		return append([]dashboardRouteRow(nil), m.derived.diagnoseRows...)
	}
	rows := m.routingPolicyRows()
	for _, a := range m.actionsNeeded() {
		rows = append(rows, dashboardRouteRow{
			label:    "client",
			match:    "watchdog observed degraded client",
			outbound: a.name,
			state:    "needs action",
			detail:   a.text,
		})
	}
	for _, f := range m.visibleProbeFindings() {
		rows = append(rows, dashboardRouteRow{
			label:    "probe",
			match:    f.Field,
			outbound: "runtime probe",
			state:    severityLabel(f.Level),
			detail:   f.Message,
		})
	}
	m.derived.diagnoseRows = append([]dashboardRouteRow(nil), rows...)
	m.derived.diagnoseRowsOK = true
	return rows
}

func (m model) routingPolicyRows() []dashboardRouteRow {
	m.ensureRuntimeState()
	if m.derived.routingRowsOK {
		return append([]dashboardRouteRow(nil), m.derived.routingRows...)
	}
	rows := []dashboardRouteRow{}
	if m.cfg != nil {
		for i, rule := range m.cfg.Routing.Rules {
			out := liveHumanOutbound(rule.Outbound)
			rows = append(rows, dashboardRouteRow{
				label:    fmt.Sprintf("%d", i+1),
				match:    routeMatchSummary(rule.Match),
				outbound: out,
				state:    m.routeStatePlain(rule.Outbound),
				detail:   "explicit route rule",
			})
		}
	}
	rows = append(rows, dashboardRouteRow{
		label:    "final",
		match:    "all remaining traffic",
		outbound: liveHumanOutbound(m.defaultRoute()),
		state:    m.routeStatePlain(m.defaultRoute()),
		detail:   "fallback after explicit route rules",
	})
	if m.cfg != nil {
		for i, r := range m.cfg.DNS.Rules {
			rows = append(rows, dashboardRouteRow{
				label:    fmt.Sprintf("dns%d", i+1),
				match:    dnsRuleMatchSummary(r),
				outbound: "dns:" + valueOrDash(r.Server),
				state:    "configured",
				detail:   "DNS rule, shown as interpreted policy",
			})
		}
	}
	m.derived.routingRows = append([]dashboardRouteRow(nil), rows...)
	m.derived.routingRowsOK = true
	return rows
}

func (m model) diagnoseActions() []struct{ name, detail string } {
	actions := []struct{ name, detail string }{
		{"Routing Master", "Use [r]/[m] to set active-profile routing targets and access groups."},
		{"Advanced Wizard", "Use [w] for sing-box mode, clients, profiles, exact routing, DNS, and supervisor."},
		{"Run doctor", "Use [d] to refresh config/runtime diagnostics before changing policy."},
		{"Restart owner", "Use [o] if sing-box lost ownership after a transient runtime failure."},
	}
	if c, ok := m.firstDegradedClient(); ok {
		actions = append([]struct{ name, detail string }{{
			"Fix " + c.Name,
			clientNextAction(c, m.clientState[c.Name].kind),
		}}, actions...)
	}
	return actions
}

func routeEditFields() []struct{ name, detail string } {
	return []struct{ name, detail string }{
		{"intent", "site, domain suffix, IP/CIDR, app process, DNS name, or default route"},
		{"target", "direct, block, or one of the active VPN clients"},
		{"scope", "active profile first; global policy only when the user chooses it"},
		{"priority", "specific rule before broad rule; final route remains last"},
		{"safety", "show target availability and role conflicts before save"},
	}
}

func routeReviewActions() []struct{ name, detail string } {
	return []struct{ name, detail string }{
		{"preview", "Show interpreted policy impact, not raw YAML."},
		{"save", "Persist through Routing Master for active-profile policy or Advanced Wizard for exact config."},
		{"verify", "Run doctor and probes after restart."},
	}
}

func (m model) firstDegradedClient() (ClientRow, bool) {
	for _, c := range m.clients {
		if !stateIsHealthy(m.clientState[c.Name].kind) {
			return c, true
		}
	}
	return ClientRow{}, false
}

func (m model) clientByOutbound(out string) (ClientRow, bool) {
	name := strings.TrimPrefix(out, "via:")
	if name == out {
		name = out
	}
	for _, c := range m.clients {
		if c.Name == name {
			return c, true
		}
	}
	return ClientRow{}, false
}

func selectedLine(selected bool, line string, width int) string {
	if !selected {
		return line
	}
	return focusStyle.Render(padRight("> "+strings.TrimLeft(line, " "), maxInt(1, width-4)))
}

func (m model) routeStatePlain(outbound string) string {
	if outbound == "direct" || outbound == "block" || outbound == "" {
		return "available"
	}
	name := strings.TrimPrefix(outbound, "via:")
	for _, c := range m.clients {
		if c.Name == name {
			if stateIsHealthy(m.clientState[c.Name].kind) {
				return "target up"
			}
			return "target down"
		}
	}
	return "not in profile"
}

func diagnoseBorder(rows []dashboardRouteRow) color.Color {
	for _, r := range rows {
		if strings.Contains(strings.ToLower(r.state), "down") ||
			strings.Contains(strings.ToLower(r.state), "error") ||
			strings.Contains(strings.ToLower(r.state), "action") {
			return borderErr
		}
	}
	return borderWarn
}

func diagnosticAdviceBorder(m model) color.Color {
	if len(m.actionsNeeded()) > 0 {
		return borderWarn
	}
	if len(m.visibleFindings()) > 0 || len(m.visibleProbeFindings()) > 0 {
		return borderWarn
	}
	return borderOK
}

func traceURLBorder(m model) color.Color {
	if m.traceBusy {
		return borderWarn
	}
	for _, step := range m.traceResult.Steps {
		switch step.Status {
		case events.TraceStepError:
			return borderErr
		case events.TraceStepWarn:
			return borderWarn
		}
	}
	if len(m.traceResult.Steps) > 0 {
		return borderOK
	}
	if m.traceFocused {
		return borderWarn
	}
	return borderDim
}

func traceStepStatusLabel(st events.TraceStepStatus) string {
	switch st {
	case events.TraceStepOK:
		return "ok"
	case events.TraceStepWarn:
		return "warn"
	case events.TraceStepError:
		return "error"
	case events.TraceStepSkipped:
		return "skipped"
	case events.TraceStepPending:
		return "pending"
	default:
		return valueOrDash(string(st))
	}
}

func flowClampIndex(idx, n int) int {
	if n <= 0 {
		return 0
	}
	if idx < 0 {
		return 0
	}
	if idx >= n {
		return n - 1
	}
	return idx
}
