package ui

import (
	"fmt"
	"image/color"
	"strings"

	"charm.land/lipgloss/v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

type dashboardTab int

const (
	tabDashboard dashboardTab = iota
	tabRouting
	tabConflicts
	tabControl
	// tabConnections is appended last so the existing [1]-[4] hotkey
	// bindings stay bound to the original tab constants (iota values
	// 0..3). The Connections surface holds the live-traffic and policy-
	// inspection panels that used to clutter Diagnose.
	tabConnections
	// tabLenses is the system-tree view ("lenses"): one collapsible tree of
	// owners/clients projected by a lens, with the focused node's drawer in a
	// persistent strip. Built from the live model via hybridTreeNodes.
	tabLenses
	// tabSysProxy is the System proxy surface: it moderates the Windows proxy
	// layers (WinHTTP / WinINET / env) that sit OUTSIDE sing-box's TUN, with
	// manual user-layer control actions. Appended last so the [1]-[6] hotkeys
	// stay bound to the original tab constants; this one binds [7].
	tabSysProxy
)

func (t dashboardTab) next() dashboardTab {
	switch t {
	case tabDashboard:
		return tabRouting
	case tabRouting:
		return tabConflicts
	case tabConflicts:
		return tabControl
	case tabControl:
		return tabConnections
	case tabConnections:
		return tabLenses
	case tabLenses:
		return tabSysProxy
	default:
		return tabDashboard
	}
}

func (t dashboardTab) prev() dashboardTab {
	switch t {
	case tabDashboard:
		return tabSysProxy
	case tabRouting:
		return tabDashboard
	case tabConflicts:
		return tabRouting
	case tabControl:
		return tabConflicts
	case tabLenses:
		return tabConnections
	case tabSysProxy:
		return tabLenses
	default:
		return tabControl
	}
}

func (m model) renderTabBar(width int) string {
	tabs := []struct {
		tab     dashboardTab
		label   string
		compact string
	}{
		{tabDashboard, "1 Dashboard", "1 Dash"},
		{tabRouting, "2 Diagnose", "2 Trace"},
		{tabConflicts, "3 Edit routes", "3 Routes"},
		{tabControl, "4 Control", "4 Control"},
		{tabConnections, "5 Connections", "5 Conns"},
		{tabLenses, "6 Lenses", "6 Lenses"},
		{tabSysProxy, "7 System proxy", "7 Proxy"},
	}

	// The labels are ASCII. Count the separators and the two padding cells
	// per tab before choosing a label set, so the last tab stays discoverable.
	fullWidth, compactWidth := len(tabs)-1, len(tabs)-1
	for _, item := range tabs {
		fullWidth += len(item.label) + 2
		compactWidth += len(item.compact) + 2
	}
	useCompact := width < fullWidth || (m.activeTab != tabDashboard && width < 116)
	padding := 1
	if useCompact && width < compactWidth {
		padding = 0
	}

	parts := make([]string, 0, len(tabs))
	for _, item := range tabs {
		if useCompact {
			item.label = item.compact
		}
		style := lipgloss.NewStyle().
			Padding(0, padding).
			Background(lipgloss.Color("#0F1720")).
			Foreground(colDim)
		if item.tab == m.activeTab {
			style = style.Bold(true).
				Background(colAccent).
				Foreground(lipgloss.Color("#FFFFFF"))
		}
		parts = append(parts, style.Render(item.label))
	}
	line := strings.Join(parts, " ")
	return lipgloss.NewStyle().
		Width(width).
		Background(lipgloss.Color("#0B1118")).
		Render(padRight(clampVisibleWidth(line, width), width))
}

func (m model) renderDashboardTabHint(width int) string {
	hint := dashboardTabHint(m.activeTab)
	return lipgloss.NewStyle().
		Width(width).
		Background(lipgloss.Color("#0B1118")).
		Foreground(lipgloss.Color("#D7FFE3")).
		Render(padRight(clampVisibleWidth(" "+hint, width), width))
}

func dashboardTabHint(tab dashboardTab) string {
	switch tab {
	case tabRouting:
		return "Trace a URL, read diagnostic advice, and check the live stack flow."
	case tabConflicts:
		return "Change sites, IPs, apps, DNS, and target clients."
	case tabControl:
		return "Inspect live Windows ownership and run explicit control actions."
	case tabConnections:
		return "Live traffic, recent failures, and reachability checks. Policy: [3] Edit routes."
	case tabLenses:
		return "Explore routing ownership and clients by lens."
	case tabSysProxy:
		return "Windows proxy layers, Pilot endpoints, and incoming connections."
	default:
		return "Choose diagnose or edit routes from one place."
	}
}

// renderRoutingTab renders the Diagnose-side configuration overview:
// one-line top strip, the layered Configuration overview, and the live
// Stack flow trace. The live-traffic and policy-inspection panels
// (route rules, DNS policy, overrides, sysproxy, live connections,
// secondary trace input, probe snapshot) moved to the Connections tab
// — see renderConnectionsTab for the destination.
func (m model) renderRoutingTab(width int) string {
	parts := []string{
		m.renderRoutingTopStrip(width),
		m.renderRoutingLayers(width),
		m.renderStackFlow(width),
	}
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

// renderRoutingTopStrip prints a one-line summary of the supervisor's
// routing posture above the Configuration overview block. It carries the
// fields users glance at most often: config mode, TUN interface name,
// default outbound, runtime owner state. Folding these into a single
// strip lets the Configuration overview stay focused on layer-level
// statistics without redundancy.
func (m model) renderRoutingTopStrip(width int) string {
	if m.cfg == nil {
		return dimStyle.Render(truncateTail("routing: config snapshot unavailable", maxInt(8, width-2)))
	}
	mode := valueOrDash(m.cfg.SingBox.ConfigMode)
	tun := valueOrDash(m.cfg.SingBox.TUNInterface)
	if m.cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		tun = "—"
	}
	rt := m.routingRuntimeSummary()
	defaultOut := liveHumanOutbound(m.defaultRoute())
	parts := []string{
		mode,
		"TUN: " + tun,
		"default → " + defaultOut,
		rt.label,
	}
	line := strings.Join(parts, "  ·  ")
	return truncateTail(line, maxInt(8, width-2))
}

func (m model) renderRoutingLayers(width int) string {
	rt := m.routingRuntimeSummary()
	rows := []struct {
		name   string
		state  string
		detail string
	}{
		{"owner", "sing-box", "TUN, DNS and default interception are owned by sing-box"},
		{"runtime", rt.label, rt.detail},
		{"profile", valueOrDash(m.activeProfile), fmt.Sprintf("%d configured clients in active stack", len(m.clients))},
		{"default", liveHumanOutbound(m.defaultRoute()), "default route after explicit rules"},
		{"rules", fmt.Sprintf("%d YAML", m.routingRuleCount()), "matched before default route"},
		{"dns", fmt.Sprintf("%d server / %d rule", m.dnsServerCount(), m.dnsRuleCount()), "DNS policy follows auto config"},
		{"probes", m.probeSummaryLabel(), "runtime reachability diagnostics; observation-only"},
	}
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("LAYER", 12)+padRight("STATE", 18)+"DETAIL") + "\n")
	for _, r := range rows {
		b.WriteString(
			padRight(r.name, 12) +
				padRight(r.state, 18) +
				truncateTail(r.detail, maxInt(12, width-34)) +
				"\n")
	}
	return boxed(" Configuration overview ", strings.TrimRight(b.String(), "\n"), borderOK, width)
}

func (m model) renderRoutingPolicy(width int) string {
	if m.cfg == nil {
		return boxed(" Routing policy ", dimStyle.Render("Config snapshot is not available in this UI session."), borderDim, width)
	}
	lines := []string{
		detailFieldLine("config_mode", valueOrDash(m.cfg.SingBox.ConfigMode), 14),
		detailFieldLine("tun", valueOrDash(m.cfg.SingBox.TUNInterface), 14),
		detailFieldLine("effective", valueOrDash(m.cfg.SingBox.EffectivePath), 14),
		detailFieldLine("default", liveHumanOutbound(m.defaultRoute()), 14),
		"",
		headerStyle.Render("runtime meaning"),
		truncateTail(liveRoutingRuntimeMeaning(m), maxInt(16, width-4)),
	}
	if m.cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		lines = append(lines,
			"",
			lvlWarnStyle.Render("manual config mode"),
			dimStyle.Render(truncateTail("supervisor reads singbox.config and does not generate routing rules from YAML", maxInt(16, width-4))),
		)
	}
	return boxed(" Routing policy ", strings.Join(lines, "\n"), borderDim, width)
}

func (m model) renderRoutingRules(width int) string {
	var rows []string
	if width < 90 && m.cfg != nil && len(m.cfg.Routing.Rules) > 0 {
		var rules []dashboardRouteRow
		for i, rule := range m.cfg.Routing.Rules {
			rules = append(rules, dashboardRouteRow{
				label: fmt.Sprintf("%d", i+1), match: routeMatchSummary(rule.Match),
				outbound: liveHumanOutbound(rule.Outbound), state: m.routeStatePlain(rule.Outbound),
			})
		}
		body := renderPolicyRows(rules, -1, width, false)
		if n := len(m.cfg.SingBox.Overrides.ExtraRouteRules); n > 0 {
			body += "\n" + dimStyle.Render(fmt.Sprintf("+ %d extra route rules", n))
		}
		return boxed(" Route rules ", body, borderDim, width)
	}
	rows = append(rows, headerStyle.Render(padRight("#", 4)+padRight("MATCH", 34)+padRight("OUTBOUND", 24)+"STATE"))
	if m.cfg != nil {
		for i, rule := range m.cfg.Routing.Rules {
			out := liveHumanOutbound(rule.Outbound)
			state := m.routeStateLabel(rule.Outbound)
			rows = append(rows, fmt.Sprintf("%-4d%s%s%s",
				i+1,
				padRight(truncateTail(routeMatchSummary(rule.Match), 33), 34),
				padRight(truncateTail(out, 23), 24),
				state))
		}
		if len(m.cfg.SingBox.Overrides.ExtraRouteRules) > 0 {
			rows = append(rows, dimStyle.Render(fmt.Sprintf("     + %d singbox.overrides.extra_route_rules", len(m.cfg.SingBox.Overrides.ExtraRouteRules))))
		}
	}
	if len(rows) == 1 {
		rows = append(rows, dimStyle.Render("     no explicit YAML route rules; traffic follows the default route"))
	}
	return boxed(" Route rules ", strings.Join(rows, "\n"), borderDim, width)
}

func (m model) renderDNSPolicy(width int) string {
	if m.cfg == nil {
		return boxed(" DNS policy ", dimStyle.Render("Config snapshot is not available in this UI session."), borderDim, width)
	}
	var rows []string
	if len(m.cfg.DNS.Servers) > 0 {
		rows = append(rows, statusTitleStyle.Render("Servers"))
		header := padRight("SERVER", 16) + padRight("ADDRESS", 30) + "VIA"
		if width < 76 {
			header = "SERVER / VIA / ADDRESS"
		}
		rows = append(rows, headerStyle.Render(header))
		for _, s := range m.cfg.DNS.Servers {
			if width < 76 {
				rows = append(rows, wrapPanelText(valueOrDash(s.Tag)+"  via "+liveHumanOutbound(s.Detour), width),
					wrapPanelText("  "+valueOrDash(s.Address), width))
				continue
			}
			rows = append(rows,
				padRight(truncateTail(valueOrDash(s.Tag), 15), 16)+
					padRight(truncateTail(valueOrDash(s.Address), 29), 30)+
					truncateTail(liveHumanOutbound(s.Detour), maxInt(8, width-48)))
		}
	}
	if len(m.cfg.DNS.Rules) > 0 {
		if len(rows) > 0 {
			rows = append(rows, "")
		}
		rows = append(rows, statusTitleStyle.Render("Rules (domain -> server)"))
		header := padRight("MATCH", 38) + "SERVER"
		if width < 76 {
			header = "MATCH / SERVER"
		}
		rows = append(rows, headerStyle.Render(header))
		for _, r := range m.cfg.DNS.Rules {
			if width < 76 {
				rows = append(rows, wrapPanelText(dnsRuleMatchSummary(r), width),
					wrapPanelText("  server "+valueOrDash(r.Server), width))
				continue
			}
			rows = append(rows,
				padRight(truncateTail(dnsRuleMatchSummary(r), 37), 38)+
					truncateTail(valueOrDash(r.Server), maxInt(8, width-40)))
		}
	}
	if len(m.cfg.SingBox.Overrides.ExtraDNSRules) > 0 {
		rows = append(rows, dimStyle.Render(fmt.Sprintf("+ %d singbox.overrides.extra_dns_rules", len(m.cfg.SingBox.Overrides.ExtraDNSRules))))
	}
	if len(rows) == 0 {
		rows = append(rows, dimStyle.Render("no YAML DNS policy; generated config uses the generator defaults"))
	}
	return boxed(" DNS policy ", strings.Join(rows, "\n"), borderDim, width)
}

// renderOverridesBox renders the singbox.overrides summary only when
// the user actually has overrides — empty/manual-mode states return ""
// so the Diagnose tab can skip the panel entirely. The route review
// flow (dashboard_flows.go) calls this directly and tolerates the empty
// string by suppressing the column.
func (m model) renderOverridesBox(width int) string {
	if m.cfg == nil {
		return ""
	}
	if m.cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		return ""
	}
	ov := m.cfg.SingBox.Overrides
	if overridesEmpty(ov) {
		return ""
	}
	rows := []string{
		headerStyle.Render(padRight("AREA", 18) + padRight("COUNT", 8) + "EFFECT"),
		overrideRow("extra_inbounds", len(ov.ExtraInbounds), "append raw inbounds"),
		overrideRow("extra_outbounds", len(ov.ExtraOutbounds), "append raw outbounds"),
		overrideRow("extra_route_rules", len(ov.ExtraRouteRules), "append route rules"),
		overrideRow("extra_dns_rules", len(ov.ExtraDNSRules), "append DNS rules"),
		overrideRow("patches", len(ov.Patches), "RFC 6902 edits"),
	}
	return boxed(" Overrides ", strings.Join(rows, "\n"), borderDim, width)
}

// renderProbeSnapshot renders only when probes are enabled or there are
// outstanding findings — the panel is dead weight on the default
// (probes.enabled: false) layout, and Diagnose has plenty of meaningful
// blocks already. Returning "" lets renderRoutingTab skip the slot.
// Probe-findings table column widths (fixed from value domain).
const (
	probeLvlW   = 4  // glyph + pad
	probeFieldW = 20 // finding field path, capped
)

func (m model) renderProbeSnapshot(width int) string {
	if m.cfg == nil {
		return ""
	}
	if !m.cfg.Probes.Enabled && len(m.probeFindings) == 0 {
		return ""
	}

	last := "pending"
	if !m.probeAt.IsZero() {
		last = m.probeAt.Format("15:04:05")
	}
	ok, warn, errc := probeFindingCounts(m.probeFindings)

	// Two compact context lines replace the seven key-value detail rows; the
	// findings become one aligned LVL/FIELD/MESSAGE table below.
	state := "off"
	if m.cfg.Probes.Enabled {
		state = "on"
	}
	summary := fmt.Sprintf("probes %s · level %s · every %s · timeout %s · last %s",
		state, valueOrDash(m.cfg.Probes.Level), durationOrDash(m.cfg.Probes.Interval),
		durationOrDash(m.cfg.Probes.Timeout), last)
	lines := []string{
		dimStyle.Render(truncateTail(summary, maxInt(16, width-4))),
		dimStyle.Render(truncateTail(fmt.Sprintf("access %s   results %d ok / %d warn / %d error",
			probeAccessSummary(m.cfg), ok, warn, errc), maxInt(16, width-4))),
	}
	if len(m.probeFindings) > 0 {
		lines = append(lines, "", headerStyle.Render(padRight("LVL", probeLvlW)+padRight("FIELD", probeFieldW)+"MESSAGE"))
		limit := 5
		if len(m.probeFindings) < limit {
			limit = len(m.probeFindings)
		}
		msgW := maxInt(16, width-4-probeLvlW-probeFieldW)
		for _, f := range m.probeFindings[:limit] {
			tag, style := cfgFindingStyle(f.Level)
			lines = append(lines,
				padRight(style.Render(tag), probeLvlW)+
					padRight(truncateTail(valueOrDash(f.Field), probeFieldW-1), probeFieldW)+
					dimStyle.Render(truncateTail(f.Message, msgW)))
		}
		if extra := len(m.probeFindings) - limit; extra > 0 {
			lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more probe result(s)", extra)))
		}
	}
	return boxed(" Probe snapshot ", strings.Join(lines, "\n"), probeSnapshotBorder(warn, errc), width)
}

func (m model) renderTraceURL(width int) string {
	ti := m.traceInput
	ti.SetWidth(maxInt(18, width-18))
	if m.traceFocused {
		_ = ti.Focus()
	} else {
		ti.Blur()
	}
	status := dimStyle.Render("idle")
	if m.traceBusy {
		status = stStyleWarn.Render("running")
	} else if len(m.traceResult.Steps) > 0 {
		status = traceResultStatusLabel(m.traceResult)
	}
	lines := []string{
		ti.View() + "  " + status,
	}
	lines = append(lines, dimStyle.Render(truncateTail(tracePresetsHint(), maxInt(20, width-4))))
	if len(m.traceResult.Steps) == 0 {
		lines = append(lines,
			dimStyle.Render(truncateTail(
				"Press [t] to focus, type a URL or pick a preset, [enter] to run.",
				maxInt(20, width-4))),
		)
	} else {
		lines = append(lines, m.renderTraceChain(width))
		if d := traceDiagnosisLine(m.traceResult, width); d != "" {
			lines = append(lines, d)
		}
		lines = append(lines, m.renderTraceStepRows(width)...)
	}
	return boxed(" Trace URL ", strings.Join(lines, "\n"), traceResultBorder(m.traceResult, m.traceBusy), width)
}

// traceDiagnosisLine renders the one-line root-cause verdict (QW1 /
// probe.DiagnoseTrace) above the per-step rows. Green for OK, amber for a
// degraded-but-reachable resource, red for a diagnosed failure. Empty when no
// diagnosis was computed.
func traceDiagnosisLine(result events.TraceURLResult, width int) string {
	if strings.TrimSpace(result.Diagnosis) == "" {
		return ""
	}
	st := stStyleErr
	switch result.DiagnosisCategory {
	case "OK":
		st = stStyleOK
	case "ResourceDegraded":
		st = stStyleWarn
	}
	return clampVisibleWidth(st.Render("Diagnosis: ")+result.Diagnosis, maxInt(10, width-4))
}

// tracePresets enumerates the keyboard shortcuts and target URLs offered
// inside the focused Trace URL input. The keys map to digits so a user
// reading the hint line ("[1] gstatic …") can hit the same digit to fire
// the trace without typing.
type tracePreset struct {
	Key   string
	Label string
	URL   string
}

func tracePresetList() []tracePreset {
	return []tracePreset{
		{Key: "1", Label: "gstatic", URL: "https://www.gstatic.com/generate_204"},
		{Key: "2", Label: "github", URL: "https://github.com"},
		{Key: "3", Label: "yandex", URL: "https://yandex.ru"},
	}
}

func tracePresetsHint() string {
	parts := []string{}
	for _, p := range tracePresetList() {
		parts = append(parts, "["+p.Key+"] "+p.Label)
	}
	parts = append(parts, "[c] custom")
	return "Presets: " + strings.Join(parts, " · ")
}

func (m model) renderTraceChain(width int) string {
	steps := m.traceResult.Steps
	parts := make([]string, 0, len(steps))
	for _, step := range steps {
		parts = append(parts, traceNode(step))
	}
	return clampVisibleWidth(strings.Join(parts, " -> "), maxInt(10, width-4))
}

func (m model) renderTraceStepRows(width int) []string {
	result := m.traceResult
	rows := []string{}
	if result.URL != "" {
		target := result.Target
		if target == "" {
			target = valueOrDash(result.Outbound)
		}
		rows = append(rows, detailFieldLine("target", truncateTail(target, maxInt(8, width-16)), 12))
	}
	if result.Client != "" || result.Outbound != "" {
		via := result.Client
		if via == "" {
			via = result.Outbound
		}
		rows = append(rows, detailFieldLine("via", truncateTail(valueOrDash(via), maxInt(8, width-16)), 12))
	}
	rows = append(rows, "")
	rows = append(rows, headerStyle.Render(padRight("STEP", 14)+padRight("STATE", 10)+"DETAIL"))
	for _, step := range result.Steps {
		detail := step.Detail
		if step.Error != "" {
			if detail != "" {
				detail += ": "
			}
			detail += step.Error
		}
		rows = append(rows,
			padRight(truncateTail(step.Name, 13), 14)+
				padRight(traceStatusLabel(step.Status), 10)+
				truncateTail(valueOrDash(detail), maxInt(8, width-28)))
	}
	return rows
}

func traceNode(step events.TraceURLStep) string {
	label := step.Name
	switch step.Status {
	case events.TraceStepOK:
		return stStyleOK.Render("[ok] ") + label
	case events.TraceStepWarn:
		return lvlWarnStyle.Render("[warn] ") + label
	case events.TraceStepError:
		return lvlErrStyle.Render("[fail] ") + label
	case events.TraceStepSkipped:
		return dimStyle.Render("[skip] ") + label
	default:
		return stStyleWarn.Render("[...] ") + label
	}
}

func traceStatusLabel(status events.TraceStepStatus) string {
	switch status {
	case events.TraceStepOK:
		return stStyleOK.Render("ok")
	case events.TraceStepWarn:
		return lvlWarnStyle.Render("warn")
	case events.TraceStepError:
		return lvlErrStyle.Render("fail")
	case events.TraceStepSkipped:
		return dimStyle.Render("skip")
	default:
		return stStyleWarn.Render("pending")
	}
}

func traceResultStatusLabel(result events.TraceURLResult) string {
	if len(result.Steps) == 0 {
		return dimStyle.Render("idle")
	}
	for _, step := range result.Steps {
		if step.Status == events.TraceStepError {
			return lvlErrStyle.Render("failed")
		}
	}
	for _, step := range result.Steps {
		if step.Status == events.TraceStepWarn {
			return lvlWarnStyle.Render("warning")
		}
	}
	return stStyleOK.Render("passed")
}

func traceResultBorder(result events.TraceURLResult, busy bool) color.Color {
	if busy {
		return borderWarn
	}
	for _, step := range result.Steps {
		if step.Status == events.TraceStepError {
			return borderErr
		}
	}
	for _, step := range result.Steps {
		if step.Status == events.TraceStepWarn {
			return borderWarn
		}
	}
	if len(result.Steps) > 0 {
		return borderOK
	}
	return borderDim
}

func (m model) renderConflictsTab(width int) string {
	queue := m.conflictRows()
	if width >= 110 {
		leftW := (width * 54) / 100
		rightW := width - leftW - 2
		return renderTwoColumns(width, leftW,
			m.renderConflictQueue(queue, leftW),
			m.renderConflictDossier(queue, rightW),
		)
	}
	return lipgloss.JoinVertical(lipgloss.Left,
		m.renderConflictQueue(queue, width),
		m.renderConflictDossier(queue, width),
	)
}

type conflictRow struct {
	level      events.Severity
	source     string
	target     string
	message    string
	resolution string
}

func (m model) conflictRows() []conflictRow {
	m.ensureRuntimeState()
	if m.derived.conflictRowsOK {
		return append([]conflictRow(nil), m.derived.conflictRows...)
	}
	rows := make([]conflictRow, 0)
	for _, a := range m.actionsNeeded() {
		level := a.level
		if level == 0 {
			level = cfgLevelWarn
		}
		if a.frozen && level < cfgLevelError {
			level = cfgLevelError
		}
		rows = append(rows, conflictRow{
			level:      level,
			source:     "runtime",
			target:     a.name,
			message:    a.text,
			resolution: runtimeResolution(a.name, a.text, a.frozen),
		})
	}
	for _, f := range m.visibleFindings() {
		rows = append(rows, conflictRow{
			level:      f.Level,
			source:     "doctor",
			target:     findingTarget(f),
			message:    f.Message,
			resolution: valueOrDash(f.Suggestion),
		})
	}
	for _, f := range m.visibleProbeFindings() {
		rows = append(rows, conflictRow{
			level:      f.Level,
			source:     "probe",
			target:     findingTarget(f),
			message:    f.Message,
			resolution: valueOrDash(f.Suggestion),
		})
	}
	m.derived.conflictRows = append([]conflictRow(nil), rows...)
	m.derived.conflictRowsOK = true
	return rows
}

func (m model) renderConflictQueue(rows []conflictRow, width int) string {
	if len(rows) == 0 {
		body := stStyleOK.Render("No active runtime actions, probe warnings, or doctor conflicts.") + "\n" +
			dimStyle.Render("Press [d] to refresh doctor checks.")
		return boxed(" Conflict queue ", body, borderOK, width)
	}
	var b strings.Builder
	b.WriteString(headerStyle.Render(padRight("SRC", 10)+padRight("TARGET", 24)+"ISSUE") + "\n")
	for _, r := range rows {
		tag, style := cfgFindingStyle(r.level)
		line := padRight(r.source, 10) +
			padRight(truncateTail(r.target, 23), 24) +
			truncateTail(r.message, maxInt(12, width-38))
		b.WriteString(style.Render(tag) + " " + line + "\n")
	}
	return boxed(" Conflict queue ", strings.TrimRight(b.String(), "\n"), conflictBorder(rows), width)
}

func (m model) renderConflictDossier(rows []conflictRow, width int) string {
	if len(rows) == 0 {
		lines := []string{
			headerStyle.Render("doctor"),
			"Last snapshot has no WARN/ERROR findings.",
			"",
			headerStyle.Render("probes"),
			"Last runtime probe snapshot has no WARN/ERROR findings.",
			"",
			headerStyle.Render("runtime"),
			"All configured clients are either up or starting.",
			"",
			dimStyle.Render("[d] refresh doctor   [r]/[m] routing master   [w] advanced"),
		}
		return boxed(" Resolution dossier ", strings.Join(lines, "\n"), borderDim, width)
	}
	r := rows[0]
	_, style := cfgFindingStyle(r.level)
	lines := []string{
		style.Render(r.target),
		"",
		detailFieldLine("source", r.source, 12),
		detailFieldLine("severity", severityLabel(r.level), 12),
		"",
		headerStyle.Render("issue"),
		truncateTail(r.message, maxInt(16, width-4)),
		"",
		headerStyle.Render("resolution"),
		truncateTail(r.resolution, maxInt(16, width-4)),
		"",
		dimStyle.Render("[d] refresh doctor   [r]/[m] routing master   [w] advanced"),
	}
	return boxed(" Resolution dossier ", strings.Join(lines, "\n"), borderDim, width)
}

func conflictBorder(rows []conflictRow) color.Color {
	for _, r := range rows {
		if r.level >= cfgLevelError {
			return borderErr
		}
	}
	return borderWarn
}

func severityLabel(level events.Severity) string {
	switch {
	case level >= cfgLevelError:
		return "error"
	case level >= cfgLevelWarn:
		return "warn"
	default:
		return "info"
	}
}

func runtimeResolution(name, text string, frozen bool) string {
	if frozen {
		return "inspect logs, fix the failing config or binary, then restart " + name
	}
	if strings.TrimSpace(text) != "" {
		return text
	}
	return "start or reconnect " + name + " outside the supervisor, then press [d] to refresh checks"
}

func conflictCountLabel(n int) string {
	if n == 0 {
		return stStyleOK.Render("ok")
	}
	return lvlWarnStyle.Render(fmt.Sprintf("%d active", n))
}

func (m model) routingRuleCount() int {
	if m.cfg == nil {
		return 0
	}
	return len(m.cfg.Routing.Rules) + len(m.cfg.SingBox.Overrides.ExtraRouteRules)
}

func (m model) dnsServerCount() int {
	if m.cfg == nil {
		return 0
	}
	return len(m.cfg.DNS.Servers)
}

func (m model) dnsRuleCount() int {
	if m.cfg == nil {
		return 0
	}
	return len(m.cfg.DNS.Rules) + len(m.cfg.SingBox.Overrides.ExtraDNSRules)
}

func (m model) probeSummaryLabel() string {
	if m.cfg == nil || !m.cfg.Probes.Enabled {
		return dimStyle.Render("off")
	}
	if len(m.probeFindings) == 0 {
		return dimStyle.Render("pending")
	}
	warn := 0
	for _, f := range m.probeFindings {
		if f.Level >= cfgLevelWarn {
			warn++
		}
	}
	if warn > 0 {
		return lvlWarnStyle.Render(fmt.Sprintf("%d warning", warn))
	}
	return stStyleOK.Render("ok")
}

func (m model) defaultRoute() string {
	if m.cfg != nil && m.cfg.Routing.Default != "" {
		return m.cfg.Routing.Default
	}
	for _, c := range m.clients {
		if c.Type == "tunnel" {
			return "via:" + c.Name
		}
	}
	for _, c := range m.clients {
		if c.Type == "proxy" {
			return "via:" + c.Name
		}
	}
	return "direct"
}

func (m model) routeStateLabel(outbound string) string {
	if outbound == "direct" || outbound == "block" || outbound == "" {
		return stStyleOK.Render("available")
	}
	name := strings.TrimPrefix(outbound, "via:")
	for _, c := range m.clients {
		if c.Name == name {
			if stateIsHealthy(m.clientState[c.Name].kind) {
				return stStyleOK.Render("target up")
			}
			return lvlWarnStyle.Render("target down")
		}
	}
	return lvlWarnStyle.Render("not in profile")
}

type routingRuntimeSummary struct {
	label  string
	detail string
	level  events.Severity
}

func (m model) routingRuntimeSummary() routingRuntimeSummary {
	switch m.state {
	case events.ConfigError:
		return routingRuntimeSummary{
			label:  lvlErrStyle.Render("config-error"),
			detail: "sing-box config could not be generated; routing owner is not active",
			level:  cfgLevelError,
		}
	case events.Frozen, events.Exited, events.Shutdown:
		return routingRuntimeSummary{
			label:  lvlErrStyle.Render("owner down"),
			detail: "sing-box is not currently owning TUN/DNS/default interception",
			level:  cfgLevelError,
		}
	case events.Starting, events.Restarting:
		return routingRuntimeSummary{
			label:  stStyleWarn.Render(m.state.String()),
			detail: "routing owner is being started; VPN client availability is still observed",
			level:  cfgLevelWarn,
		}
	}

	conflicts := len(m.visibleFindings())
	if conflicts > 0 {
		return routingRuntimeSummary{
			label:  lvlWarnStyle.Render("conflict"),
			detail: fmt.Sprintf("%d doctor finding(s) may affect routing ownership or client wiring", conflicts),
			level:  cfgLevelWarn,
		}
	}
	probeConflicts := len(m.visibleProbeFindings())
	if probeConflicts > 0 {
		return routingRuntimeSummary{
			label:  lvlWarnStyle.Render("probe-fail"),
			detail: fmt.Sprintf("%d runtime probe warning(s); route ownership and activator state are unchanged", probeConflicts),
			level:  cfgLevelWarn,
		}
	}

	down := 0
	for _, c := range m.clients {
		if !stateIsHealthy(m.clientState[c.Name].kind) {
			down++
		}
	}
	if down > 0 {
		return routingRuntimeSummary{
			label:  lvlWarnStyle.Render("degraded"),
			detail: fmt.Sprintf("%d client target(s) unavailable; sing-box still owns routing", down),
			level:  cfgLevelWarn,
		}
	}
	if len(m.clients) == 0 {
		return routingRuntimeSummary{
			label:  stStyleOK.Render("owner-only"),
			detail: "no VPN client routes configured; sing-box is the only active routing target",
			level:  cfgLevelInfo,
		}
	}
	return routingRuntimeSummary{
		label:  stStyleOK.Render("ready"),
		detail: "sing-box owns routing and all configured VPN clients are available or starting",
		level:  cfgLevelInfo,
	}
}

func liveRoutingRuntimeMeaning(m model) string {
	rt := m.routingRuntimeSummary()
	final := liveHumanOutbound(m.defaultRoute())
	if rt.level >= cfgLevelWarn {
		return rt.detail + " Default route still points to " + final + "."
	}
	if m.routingRuleCount() == 0 {
		return "No explicit rules: sing-box sends default route traffic to " + final + "."
	}
	return fmt.Sprintf("Rules are evaluated top-to-bottom; default route traffic goes to %s.", final)
}

func liveHumanOutbound(out string) string {
	switch out {
	case "", "direct":
		return "direct"
	case "block":
		return "block"
	}
	if strings.HasPrefix(out, "via:") {
		return strings.TrimPrefix(out, "via:")
	}
	return out
}

func routeMatchSummary(match config.RouteMatch) string {
	parts := []string{}
	if len(match.DomainSuffix) > 0 {
		parts = append(parts, "domain "+strings.Join(match.DomainSuffix, ","))
	}
	if len(match.IPCidr) > 0 {
		parts = append(parts, "ip "+strings.Join(match.IPCidr, ","))
	}
	if len(match.GeoIP) > 0 {
		parts = append(parts, "geoip "+strings.Join(match.GeoIP, ","))
	}
	if len(match.ProcessName) > 0 {
		parts = append(parts, "process "+strings.Join(match.ProcessName, ","))
	}
	if len(parts) == 0 {
		return "any"
	}
	return strings.Join(parts, "; ")
}

func dnsRuleMatchSummary(rule config.DNSRule) string {
	if len(rule.DomainSuffix) == 0 {
		return "any"
	}
	return "domain " + strings.Join(rule.DomainSuffix, ",")
}

func overrideRow(area string, count int, effect string) string {
	countLabel := dimStyle.Render("0")
	if count > 0 {
		countLabel = lvlWarnStyle.Render(fmt.Sprintf("%d", count))
	}
	return padRight(area, 18) + padRight(countLabel, 8) + effect
}

func overridesEmpty(ov config.Overrides) bool {
	return len(ov.ExtraInbounds) == 0 &&
		len(ov.ExtraOutbounds) == 0 &&
		len(ov.ExtraRouteRules) == 0 &&
		len(ov.ExtraDNSRules) == 0 &&
		len(ov.Patches) == 0
}

func probeFindingCounts(findings []events.ConfigFinding) (ok, warn, errc int) {
	for _, f := range findings {
		switch {
		case f.Level >= cfgLevelError:
			errc++
		case f.Level >= cfgLevelWarn:
			warn++
		default:
			ok++
		}
	}
	return ok, warn, errc
}

func probeAccessSummary(cfg *config.Config) string {
	if cfg == nil {
		return "—"
	}
	parts := []string{}
	if cfg.Probes.Access.PublicInternet {
		parts = append(parts, "public")
	}
	corp := cfg.Probes.Access.Corporate
	corpTargets := len(corp.Domains) + len(corp.URLs) + len(corp.IPs)
	if corp.Enabled || corpTargets > 0 {
		parts = append(parts, fmt.Sprintf("corp:%d", corpTargets))
	}
	if cfg.Probes.DiscoverFromVPNConfigs {
		parts = append(parts, "vpn-config discovery")
	}
	if len(parts) == 0 {
		return "default public"
	}
	return strings.Join(parts, ", ")
}

func probeSnapshotBorder(warn, errc int) color.Color {
	switch {
	case errc > 0:
		return borderErr
	case warn > 0:
		return borderWarn
	default:
		return borderOK
	}
}

func valueOrDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "—"
	}
	return s
}
