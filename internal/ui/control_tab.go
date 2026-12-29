package ui

import (
	"context"
	"fmt"
	"image/color"
	"path/filepath"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/bootstrapdiag"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/control"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/routediag"
	"singbox-watchdog/internal/vpnconfig"
)

const (
	controlMetricTarget    = control.DefaultCompetingMetric
	controlSnapshotTimeout = 3 * time.Second
)

func (m model) activateDashboardTab(tab dashboardTab, now time.Time) (model, tea.Cmd) {
	m.activeTab = tab
	m.resetFlow()
	if tab == tabLenses {
		m = m.lensFocusFirstProblem()
	}
	return m, nil
}

func (m model) shouldStartControlSnapshotScan(now time.Time) bool {
	return m.controlSnapshotUpdater.shouldStart(m, now)
}

func (m model) startManualControlSnapshotScan(now time.Time) (model, tea.Cmd) {
	if m.controlSnapshotBusy {
		m.appendLog(eventsLogInfo(now, "control snapshot already running"))
		return m, nil
	}
	m.controlSnapshotBusy = true
	m.appendLog(eventsLogInfo(now, "control snapshot refresh started"))
	return m, refreshControlSnapshotCmd()
}

func eventsLogInfo(at time.Time, msg string) events.LogEntry {
	return events.LogEntry{At: at, Level: events.LvlInfo, Source: events.SrcUI, Msg: msg}
}

func refreshControlSnapshotCmd() tea.Cmd {
	return func() tea.Msg {
		start := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), controlSnapshotTimeout)
		defer cancel()
		snap, err := routediag.LiveSnapshot(ctx, controlSnapshotTimeout)
		ports := discover.ListeningPorts()
		profiles := vpnconfig.Discover()
		return controlSnapshotMsg{
			snapshot: snap,
			ports:    ports,
			profiles: profiles,
			err:      err,
			at:       time.Now(),
			duration: time.Since(start),
		}
	}
}

func (m model) renderControlTab(width int) string {
	parts := m.secondaryTabPrelude(width)
	parts = append(parts, m.renderControlOwnerSnapshot(width))
	if width >= 116 {
		// Pair the four narrow control blocks into two side-by-side rows: each
		// runs ~50-65 cols in a full-width box, so the empty right half is
		// filled by a sibling instead of wasted (and the tab is half as tall).
		leftW := (width * 54) / 100
		parts = append(parts, renderTwoColumns(width, leftW,
			m.renderControlActions(leftW),
			m.renderControlPortsAndNRPT(width-leftW-2),
		))
		half := (width - 2) / 2
		parts = append(parts, renderTwoColumns(width, half,
			m.renderControlBootstrap(half),
			m.renderControlProcesses(width-half-2),
		))
	} else {
		parts = append(parts,
			m.renderControlActions(width),
			m.renderControlBootstrap(width),
			m.renderControlProcesses(width),
			m.renderControlPortsAndNRPT(width),
		)
	}
	if width >= 116 && m.shouldRenderSystemClients() {
		half := (width - 2) / 2
		parts = append(parts, renderTwoColumns(width, half,
			m.renderHostsDNSCachePanel(half),
			m.renderSystemClientsBox(width-half-2),
		))
	} else {
		parts = append(parts, m.renderHostsDNSCachePanel(width))
		if m.shouldRenderSystemClients() {
			parts = append(parts, m.renderSystemClientsBox(width))
		}
	}
	return m.renderTabWithLogs(width, parts)
}

func (m model) renderControlOwnerSnapshot(width int) string {
	if m.controlSnapshotBusy && m.controlSnapshotAt.IsZero() {
		return boxed(" Owner snapshot ", dimStyle.Render("Reading Windows routes, DNS, adapters, NRPT, processes, and services..."), borderDim, width)
	}
	innerW := maxInt(1, width-4)
	lines := []string{}
	if !m.controlSnapshotAt.IsZero() {
		lines = append(lines, detailFieldLine("last", m.controlSnapshotAt.Format("15:04:05"), 12))
	}
	if m.controlSnapshotErr != "" {
		lines = append(lines, lvlWarnStyle.Render(truncateTail("snapshot warning: "+m.controlSnapshotErr, maxInt(16, width-4))))
	}
	if guardLine := renderKaringGuardLine(detectKaringGuardState(m.cfg, m.activeProfile), width); guardLine != "" {
		lines = append(lines, guardLine)
	}
	if egressLine := renderEgressLine(m.egress, m.cfg.TUNCarriesIPv6(), width); egressLine != "" {
		lines = append(lines, egressLine)
	}
	routes := sortedOwnerRoutes(controlSnapshotOwnerRoutes(m.controlSnapshot))
	if len(routes) == 0 {
		lines = append(lines, dimStyle.Render("No default routes captured yet."))
	} else {
		rows := controlOwnerRows(m.cfg, routes, m.controlVPNProfiles)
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
			for _, row := range rows {
				r := row.route
				metric := fmt.Sprintf("%d+%d=%d", r.RouteMetric, r.InterfaceMetric, r.TotalMetric())
				line := padRight(r.DestinationPrefix, 15) +
					padRight(truncateTail(r.InterfaceAlias, 30), 31) +
					padRight(row.auth, 11) +
					padRight(fmt.Sprintf("%d", r.InterfaceIndex), 6) +
					padRight(metric, 15) +
					padRight(truncateTail(row.issue, issueW-1), issueW) +
					truncateTail(row.action, actionW)
				lines = append(lines, styleOwnerSnapshotRouteByAction(line, row.action, row.severity))
			}
		} else {
			lines = append(lines, headerStyle.Render(
				padRight("DEST", 15)+
					padRight("OWNER", 33)+
					padRight("IF", 6)+
					"METRIC"))
			for _, row := range rows {
				r := row.route
				metric := fmt.Sprintf("%d+%d=%d", r.RouteMetric, r.InterfaceMetric, r.TotalMetric())
				line := padRight(r.DestinationPrefix, 15) +
					padRight(truncateTail(r.InterfaceAlias, 32), 33) +
					padRight(fmt.Sprintf("%d", r.InterfaceIndex), 6) +
					metric
				lines = append(lines, styleOwnerSnapshotRouteByAction(line, row.action, row.severity))
				actionLine := "  ACTION " + row.auth + " - " + row.action
				issueLine := "  ISSUE " + row.issue
				lines = append(lines, styleOwnerSnapshotRouteByAction(truncateTail(actionLine, innerW), row.action, row.severity))
				lines = append(lines, styleOwnerSnapshotRouteByAction(truncateTail(issueLine, innerW), row.action, row.severity))
			}
		}
	}
	if recent := m.routeTimeline.Recent(5); len(recent) > 0 {
		lines = append(lines, "", headerStyle.Render("Recent owners (IPv4 default route)"))
		for _, w := range recent {
			lines = append(lines, truncateTail(formatRouteWinner(w), maxInt(16, width-4)))
		}
		if extra := m.routeTimeline.Len() - len(recent); extra > 0 {
			lines = append(lines, dimStyle.Render("+ "+intStr(extra)+" earlier transition(s)"))
		}
	}
	mirror, sev := ipv6MirrorSummary(m.cfg, m.controlSnapshot)
	lines = append(lines, "", headerStyle.Render("IPv6 mirror"))
	switch sev {
	case "warn":
		lines = append(lines, lvlWarnStyle.Render(truncateTail(mirror, maxInt(16, width-4))))
	case "ok":
		lines = append(lines, stStyleOK.Render(truncateTail(mirror, maxInt(16, width-4))))
	default:
		lines = append(lines, dimStyle.Render(truncateTail(mirror, maxInt(16, width-4))))
	}
	if len(m.controlSnapshot.DNS) > 0 {
		if findings := controlDNSOwnerFindings(m.cfg, m.controlSnapshot); len(findings) > 0 {
			lines = append(lines, "", headerStyle.Render("DNS issues"))
			for _, f := range findings {
				lines = append(lines, lvlWarnStyle.Render(truncateTail("WARN "+f.Message, maxInt(16, width-4))))
				if f.Suggestion != "" {
					lines = append(lines, lvlWarnStyle.Render(truncateTail("ACTION "+f.Suggestion, maxInt(16, width-4))))
				}
			}
		}
		lines = append(lines, "", headerStyle.Render("DNS bindings"))
		for _, row := range limitDNSRows(m.controlSnapshot.DNS, 5) {
			lines = append(lines, truncateTail(row.InterfaceAlias+": "+strings.Join(row.ServerAddresses, ","), maxInt(16, width-4)))
		}
		if extra := len(m.controlSnapshot.DNS) - 5; extra > 0 {
			lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more DNS interface(s)", extra)))
		}
	}
	return boxed(" Owner snapshot ", strings.Join(lines, "\n"), controlSnapshotBorder(m), width)
}

func (m model) renderControlBootstrap(width int) string {
	endpoints := bootstrapdiag.Analyze(m.cfg, m.activeProfile, m.controlVPNProfiles)
	lines := []string{headerStyle.Render(padRight("VPN", 12) + padRight("ENDPOINT", 34) + "STATUS")}
	if len(endpoints) == 0 {
		lines = append(lines, dimStyle.Render("No OpenVPN/AnyConnect bootstrap endpoints found for this profile."))
	} else {
		for _, ep := range limitBootstrapEndpoints(endpoints, 8) {
			statusText := bootstrapStatus(m.cfg, ep)
			status := stStyleOK.Render(statusText)
			if statusText == "missing" {
				status = lvlWarnStyle.Render("missing")
			}
			lines = append(lines,
				padRight(bootstrapTypeShort(ep.Type), 12)+
					padRight(truncateTail(bootstrapdiag.Label(ep), 33), 34)+
					status)
			if statusText == "missing" {
				lines = append(lines, dimStyle.Render("  add: "+truncateTail(ep.Match+" -> direct", maxInt(12, width-9))))
			}
		}
		if extra := len(endpoints) - 8; extra > 0 {
			lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more endpoint(s)", extra)))
		}
	}
	return boxed(" Bootstrap endpoints ", strings.Join(lines, "\n"), controlBootstrapBorder(m.cfg, endpoints), width)
}

// Control-actions table column widths (fixed from value domain).
const (
	ctrlActW   = 18 // "[x] penalize 9999"
	ctrlIfaceW = 24 // interface alias, capped
	ctrlScopeW = 16 // IPv4/IPv6 or client name, capped
)

// renderControlActions collapses the four former mini-tables (penalize metric /
// restore auto / disable TUN / enable TUN) into ONE verdict-per-row table: the
// signal is the ACTION to take, not which of four categories a row sits in. The
// interface is demoted to a column; each row leads with its hotkey+verb. A
// compact legend below keeps the hotkeys discoverable when there are no rows.
func (m model) renderControlActions(width int) string {
	penalize := control.MetricTargets(m.cfg, m.activeProfile, m.controlSnapshot, controlMetricTarget)
	restore := control.RestoreTargets(m.cfg, m.activeProfile, m.controlSnapshot, controlMetricTarget)
	disable := control.ProxyTUNDisableTargets(m.cfg, m.activeProfile, m.controlSnapshot)
	enable := control.ProxyTUNEnableTargets(m.cfg, m.activeProfile, m.controlSnapshot)

	type actRow struct{ action, iface, scope, state string }
	var rows []actRow
	for _, t := range penalize {
		rows = append(rows, actRow{fmt.Sprintf("[x] penalize %d", t.NewMetric), t.InterfaceAlias, t.AddressFamily, fmt.Sprintf("metric %d", t.OldMetric)})
	}
	for _, t := range restore {
		rows = append(rows, actRow{"[z] restore auto", t.InterfaceAlias, t.AddressFamily, fmt.Sprintf("metric %d", t.OldMetric)})
	}
	for _, t := range disable {
		rows = append(rows, actRow{"[v] disable TUN", t.InterfaceAlias, valueOrDash(t.Client), valueOrDash(t.Status)})
	}
	for _, t := range enable {
		rows = append(rows, actRow{"[u] enable TUN", t.InterfaceAlias, valueOrDash(t.Client), valueOrDash(t.Status)})
	}

	stateW := maxInt(10, width-4-ctrlActW-ctrlIfaceW-ctrlScopeW)
	lines := []string{headerStyle.Render(
		padRight("ACTION", ctrlActW) + padRight("INTERFACE", ctrlIfaceW) +
			padRight("SCOPE", ctrlScopeW) + "STATE")}
	if width < 86 {
		lines = []string{headerStyle.Render("ACTION / INTERFACE"), dimStyle.Render("Scope and current state below each action")}
	}
	if len(rows) == 0 {
		lines = append(lines, stStyleOK.Render("No interface actions suggested."))
	} else {
		for _, r := range rows {
			if width < 86 {
				lines = append(lines,
					headerStyle.Render(r.action),
					"  "+truncateTail(r.iface, maxInt(1, width-6)),
					"  "+truncateTail(r.scope+"  |  "+r.state, maxInt(1, width-6)))
				continue
			}
			lines = append(lines,
				padRight(r.action, ctrlActW)+
					padRight(truncateTail(r.iface, ctrlIfaceW-1), ctrlIfaceW)+
					padRight(truncateTail(r.scope, ctrlScopeW-1), ctrlScopeW)+
					truncateTail(r.state, stateW))
		}
	}
	lines = append(lines, "",
		dimStyle.Render(wrapPanelText("[x] metric  [z] restore  [v] TUN off  [u] TUN on", width)),
		dimStyle.Render(truncateTail("[ctrl+s] refresh snapshot   [d] doctor", maxInt(16, width-4))))
	return boxed(" Control actions ", strings.Join(lines, "\n"), controlActionsBorder(penalize, disable, enable), width)
}

// Processes-and-services table column widths (fixed from value domain).
const (
	procNameW   = 26
	procTypeW   = 9  // "process" / "service"
	procStatusW = 12 // PID or service status
)

// renderControlProcesses lists known VPN processes and services in ONE table
// distinguished by a TYPE column, instead of two separately-schema'd sections.
func (m model) renderControlProcesses(width int) string {
	detailW := maxInt(8, width-4-procNameW-procTypeW-procStatusW)
	lines := []string{headerStyle.Render(
		padRight("NAME", procNameW) + padRight("TYPE", procTypeW) + padRight("STATUS/PID", procStatusW) + "DETAIL")}
	procs := m.controlSnapshot.Processes
	svcs := m.controlSnapshot.Services
	if len(procs) == 0 && len(svcs) == 0 {
		lines = append(lines, dimStyle.Render("No known VPN processes or services captured."))
		return boxed(" Processes and services ", strings.Join(lines, "\n"), borderDim, width)
	}
	for _, p := range limitProcesses(procs, 8) {
		path := p.Path
		if path != "" {
			path = filepath.Base(path)
		}
		lines = append(lines,
			padRight(truncateTail(p.Name, procNameW-1), procNameW)+
				padRight("process", procTypeW)+
				padRight(fmt.Sprintf("%d", p.PID), procStatusW)+
				truncateTail(valueOrDash(path), detailW))
	}
	if extra := len(procs) - 8; extra > 0 {
		lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more process(es)", extra)))
	}
	for _, s := range limitServices(svcs, 6) {
		lines = append(lines,
			padRight(truncateTail(s.Name, procNameW-1), procNameW)+
				padRight("service", procTypeW)+
				padRight(truncateTail(valueOrDash(s.Status), procStatusW-1), procStatusW)+
				truncateTail(valueOrDash(s.StartType), detailW))
	}
	if extra := len(svcs) - 6; extra > 0 {
		lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more service(s)", extra)))
	}
	return boxed(" Processes and services ", strings.Join(lines, "\n"), borderDim, width)
}

func (m model) renderControlPortsAndNRPT(width int) string {
	lines := []string{headerStyle.Render(padRight("PORT", 8) + padRight("PID", 8) + "PROCESS")}
	ports := vpnRelevantPorts(m.controlPorts)
	if len(ports) == 0 {
		lines = append(lines, dimStyle.Render("No known VPN proxy/listener ports captured."))
	} else {
		for _, p := range limitPorts(ports, 8) {
			proc := p.ProcessName
			if proc == "" {
				proc = "pid " + fmt.Sprintf("%d", p.PID)
			}
			lines = append(lines,
				padRight(fmt.Sprintf("%d", p.Port), 8)+
					padRight(fmt.Sprintf("%d", p.PID), 8)+
					truncateTail(proc, maxInt(8, width-20)))
		}
		if extra := len(ports) - 8; extra > 0 {
			lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more port(s)", extra)))
		}
	}
	lines = append(lines, "", headerStyle.Render("NRPT"))
	if len(m.controlSnapshot.NRPT) == 0 {
		lines = append(lines, dimStyle.Render("No NRPT rules captured."))
	} else {
		for _, r := range limitNRPT(m.controlSnapshot.NRPT, 5) {
			ns := strings.Join(r.Namespace, ",")
			if ns == "" {
				ns = r.DisplayName
			}
			lines = append(lines, truncateTail(ns+" -> "+strings.Join(r.NameServers, ","), maxInt(16, width-4)))
			via := nrptResolvesVia(m.cfg, r)
			lines = append(lines, dimStyle.Render(truncateTail("  RESOLVES VIA: "+via, maxInt(16, width-4))))
		}
		if extra := len(m.controlSnapshot.NRPT) - 5; extra > 0 {
			lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more NRPT rule(s)", extra)))
		}
	}
	return boxed(" Ports and DNS policy ", strings.Join(lines, "\n"), borderDim, width)
}

func bootstrapTypeShort(typ string) string {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "anyconnect":
		return "AnyConnect"
	case "openvpn":
		return "OpenVPN"
	default:
		return "VPN"
	}
}

// nrptResolvesVia explains where a Windows NRPT rule actually sends
// queries given the supervisor's static config. The return string is a
// short, user-readable trail like:
//
//	→ sing-box DNS · dns-cf (via:karing)
//	→ sing-box DNS · default chain
//	→ external 10.1.1.1 — bypasses sing-box
//	→ ?
//
// We do not fire a real DNS probe here. The intent is to answer
// "would this namespace resolve through sing-box or around it?" using
// only the snapshot + YAML state, which keeps the panel responsive and
// safe even when the network is unhealthy.
func nrptResolvesVia(cfg *config.Config, rule routediag.NRPTRule) string {
	if len(rule.NameServers) == 0 {
		return "?"
	}
	loopback := false
	for _, raw := range rule.NameServers {
		host := strings.TrimSpace(raw)
		// Strip optional :port for the loopback test.
		if i := strings.LastIndexByte(host, ':'); i >= 0 && !strings.Contains(host[:i], ":") {
			host = host[:i]
		}
		host = strings.Trim(host, "[]")
		if isLocalHost(host) {
			loopback = true
			break
		}
	}
	if !loopback {
		return "external " + rule.NameServers[0] + " — bypasses sing-box"
	}
	// NRPT delegates to sing-box; figure out which YAML DNS rule (if any)
	// will match the first concrete namespace value.
	if cfg == nil {
		return "sing-box DNS · ?"
	}
	probeName := nrptProbeName(rule)
	if probeName == "" {
		return "sing-box DNS · default chain"
	}
	for i, dr := range cfg.DNS.Rules {
		for _, suf := range dr.DomainSuffix {
			if matchSuffix(probeName, suf) {
				detour := dnsDetourLabel(cfg, dr.Server)
				return fmt.Sprintf("sing-box DNS · [#%d] %s%s", i+1, dr.Server, detour)
			}
		}
	}
	if len(cfg.DNS.Servers) > 0 {
		detour := dnsDetourLabel(cfg, cfg.DNS.Servers[0].Tag)
		return "sing-box DNS · default → " + cfg.DNS.Servers[0].Tag + detour
	}
	return "sing-box DNS · default chain"
}

func nrptProbeName(rule routediag.NRPTRule) string {
	for _, ns := range rule.Namespace {
		ns = strings.TrimSpace(ns)
		if ns == "" {
			continue
		}
		ns = strings.Trim(ns, ".")
		if strings.HasPrefix(ns, "*.") {
			ns = strings.TrimPrefix(ns, "*.")
		}
		return strings.ToLower(ns)
	}
	return ""
}

func matchSuffix(host, suffix string) bool {
	host = strings.Trim(strings.ToLower(host), ".")
	s := strings.Trim(strings.ToLower(strings.TrimSpace(suffix)), ".")
	s = strings.TrimPrefix(s, "*.")
	if s == "" {
		return false
	}
	return host == s || strings.HasSuffix(host, "."+s)
}

func dnsDetourLabel(cfg *config.Config, tag string) string {
	if cfg == nil || tag == "" {
		return ""
	}
	for _, srv := range cfg.DNS.Servers {
		if srv.Tag == tag {
			detour := strings.TrimSpace(srv.Detour)
			if detour == "" {
				return ""
			}
			return " (" + detour + ")"
		}
	}
	return ""
}

// ipv6MirrorSummary turns the snapshot's IPv6 routes into one short
// status line plus a severity tag. The Diagnose surface already shows
// every route in a table; the mirror exists so users can answer the
// most common IPv6 question — "is v6 covered or am I leaking?" —
// without scanning the table.
//
// Severity levels:
//   - "ok"   — sing-box has both ::/1 + 8000::/1 split routes,
//     covering v6 the same way the IPv4 split covers v4.
//   - "warn" — non-Pilot interface owns ::/0 without a covering split.
//   - "info" — no IPv6 default route was observed (typical when the
//     ISP doesn't hand out v6, harmless).
func ipv6MirrorSummary(cfg *config.Config, snap routediag.Snapshot) (string, string) {
	var defaultRoutes, splitLeft, splitRight []routediag.Route
	for _, r := range snap.OwnerRoutes {
		switch r.DestinationPrefix {
		case "::/0":
			defaultRoutes = append(defaultRoutes, r)
		case "::/1":
			splitLeft = append(splitLeft, r)
		case "8000::/1":
			splitRight = append(splitRight, r)
		}
	}
	if len(defaultRoutes) == 0 && len(splitLeft) == 0 && len(splitRight) == 0 {
		return "no IPv6 default route captured (ISP may not provide v6)", "info"
	}
	pilotSplit := false
	if hasPilotPrefix(cfg, splitLeft) && hasPilotPrefix(cfg, splitRight) {
		pilotSplit = true
	}
	if pilotSplit {
		return "covered by sing-box (::/1 + 8000::/1 split routes own v6 traffic)", "ok"
	}
	if len(defaultRoutes) > 0 {
		owner := controlOwnerShortName(defaultRoutes[0].InterfaceAlias)
		if controlOwnerLooksLikePilot(defaultRoutes[0].InterfaceAlias, cfg) {
			return "::/0 via sing-box TUN (no split; full-tunnel v6)", "ok"
		}
		return "::/0 via " + owner + " — non-Pilot interface owns v6 (leak risk)", "warn"
	}
	return "partial split routes only (::/1 or 8000::/1 missing) — review v6 coverage", "warn"
}

func hasPilotPrefix(cfg *config.Config, routes []routediag.Route) bool {
	for _, r := range routes {
		if controlOwnerLooksLikePilot(r.InterfaceAlias, cfg) {
			return true
		}
	}
	return false
}

// formatRouteWinner renders one timeline entry. Format:
//
//	HH:MM:SS  <owner-short>  metric=R+I=T  [pilot|external]
//
// Time uses the local timezone — users compare it against their own
// clock when triaging "why did the VPN suddenly drop". The owner short
// name is the same controlOwnerShortName the live table uses, so a
// shift between rows is easy to spot at a glance.
func formatRouteWinner(w routediag.RouteWinner) string {
	owner := controlOwnerShortName(w.InterfaceAlias)
	if owner == "" {
		owner = "owner"
	}
	return w.At.Local().Format("15:04:05") +
		"  " + owner +
		"  " + fmt.Sprintf("metric=%d+%d=%d", w.RouteMetric, w.InterfaceMetric, w.TotalMetric())
}

func sortedDefaultRoutes(routes []routediag.Route) []routediag.Route {
	out := append([]routediag.Route(nil), routes...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].DestinationPrefix != out[j].DestinationPrefix {
			return out[i].DestinationPrefix < out[j].DestinationPrefix
		}
		return out[i].TotalMetric() < out[j].TotalMetric()
	})
	return out
}

type controlOwnerRow struct {
	route    routediag.Route
	auth     string
	action   string
	issue    string
	severity string
}

func controlSnapshotOwnerRoutes(snap routediag.Snapshot) []routediag.Route {
	if len(snap.OwnerRoutes) > 0 {
		return snap.OwnerRoutes
	}
	return snap.DefaultRoutes
}

func sortedOwnerRoutes(routes []routediag.Route) []routediag.Route {
	out := append([]routediag.Route(nil), routes...)
	sort.SliceStable(out, func(i, j int) bool {
		oi, oj := ownerRouteOrder(out[i].DestinationPrefix), ownerRouteOrder(out[j].DestinationPrefix)
		if oi != oj {
			return oi < oj
		}
		if out[i].DestinationPrefix != out[j].DestinationPrefix {
			return out[i].DestinationPrefix < out[j].DestinationPrefix
		}
		return out[i].TotalMetric() < out[j].TotalMetric()
	})
	return out
}

func ownerRouteOrder(prefix string) int {
	switch prefix {
	case "0.0.0.0/1":
		return 10
	case "128.0.0.0/1":
		return 11
	case "0.0.0.0/0":
		return 20
	case "::/1":
		return 30
	case "8000::/1":
		return 31
	case "::/0":
		return 40
	default:
		return 100
	}
}

func controlOwnerRows(cfg *config.Config, routes []routediag.Route, vpnProfiles []vpnconfig.Profile) []controlOwnerRow {
	ipv4PilotSplit := hasPilotSplitRoutes(cfg, routes, "0.0.0.0/1", "128.0.0.0/1")
	ipv6PilotSplit := hasPilotSplitRoutes(cfg, routes, "::/1", "8000::/1")
	bestByPrefix := bestRouteKeys(routes)
	openVPNHint := controlOpenVPNFullTunnelHint(vpnProfiles)
	out := make([]controlOwnerRow, 0, len(routes))
	for _, r := range routes {
		out = append(out, controlOwnerRowForRoute(cfg, r, bestByPrefix[routeKey(r)], ipv4PilotSplit, ipv6PilotSplit, openVPNHint))
	}
	return out
}

func controlDNSOwnerFindings(cfg *config.Config, snap routediag.Snapshot) []routediag.Finding {
	findings := routediag.Analyze(cfg, "", snap)
	out := make([]routediag.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Field == "dns.owner" && f.Level >= routediag.LevelWarn {
			out = append(out, f)
		}
	}
	return out
}

func controlOwnerRowForRoute(cfg *config.Config, r routediag.Route, bestForPrefix, ipv4PilotSplit, ipv6PilotSplit bool, openVPNHint controlFullTunnelHint) controlOwnerRow {
	owner := controlOwnerShortName(r.InterfaceAlias)
	pilot := controlOwnerLooksLikePilot(r.InterfaceAlias, cfg)
	row := controlOwnerRow{route: r, severity: "ok"}
	switch r.DestinationPrefix {
	case "0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1":
		if pilot {
			row.auth = "hard win"
			row.action = "OK: no action; Pilot wins"
			if strings.Contains(r.DestinationPrefix, ":") {
				row.issue = "none: IPv6 stays on Pilot"
			} else {
				row.issue = "none: IPv4 stays on Pilot"
			}
			return row
		}
		return controlOwnerSplitRow(row, owner, bestForPrefix, controlOwnerSplitCoveredByPilot(r.DestinationPrefix, ipv4PilotSplit, ipv6PilotSplit), openVPNHint)
	case "0.0.0.0/0":
		if ipv4PilotSplit && !pilot {
			row.auth = "standby"
			row.action = "OK: /1 bypasses it"
			row.issue = "low: scary but bypassed"
			return row
		}
		return controlOwnerDefaultRow(row, pilot, bestForPrefix, owner, "IPv4", "0.0.0.0/0")
	case "::/0":
		if ipv6PilotSplit && !pilot {
			row.auth = "standby"
			row.action = "OK: /1 bypasses it"
			row.issue = "low: scary but bypassed"
			return row
		}
		return controlOwnerDefaultRow(row, pilot, bestForPrefix, owner, "IPv6", "::/0")
	default:
		return controlOwnerDefaultRow(row, pilot, bestForPrefix, owner, "route", r.DestinationPrefix)
	}
}

func controlOwnerSplitRow(row controlOwnerRow, owner string, bestForPrefix, pilotSplit bool, openVPNHint controlFullTunnelHint) controlOwnerRow {
	family := controlOwnerRouteFamily(row.route.DestinationPrefix)
	row.severity = "warn"
	if bestForPrefix {
		row.auth = "hard win"
	} else {
		row.auth = "backup"
	}
	if !pilotSplit {
		row.issue = fmt.Sprintf("%s bypasses Pilot via %s /1", family, owner)
		row.action = "Enable Pilot strict_route"
		return row
	}
	if bestForPrefix {
		row.issue = fmt.Sprintf("%s /1 outranks Pilot by metric", owner)
		row.action = fmt.Sprintf("Press [x] to penalize %s metrics", owner)
		return row
	}
	if strings.EqualFold(owner, "OpenVPN") {
		if openVPNHint.found {
			row.issue = "OpenVPN profile requests full-tunnel"
			row.action = controlOpenVPNFullTunnelAction(openVPNHint.directive)
			return row
		}
		row.issue = "OpenVPN/server pushes full-tunnel /1"
		row.action = "Ask for split-tunnel OpenVPN profile"
		return row
	}
	row.issue = fmt.Sprintf("%s split route is present", owner)
	row.action = "OK: Pilot split route wins"
	row.severity = "ok"
	return row
}

func controlOwnerDefaultRow(row controlOwnerRow, pilot, bestForPrefix bool, owner, family, prefix string) controlOwnerRow {
	if bestForPrefix {
		row.auth = "full win"
		if pilot {
			row.action = "OK: no action; Pilot wins"
			row.issue = fmt.Sprintf("none: %s stays on Pilot", family)
			return row
		}
		row.action = fmt.Sprintf("FIX: turn off %s TUN/full-route. No Pilot %s guard; %s lets %s win", owner, family, prefix, owner)
		row.issue = fmt.Sprintf("%s bypasses Pilot", family)
		row.severity = "warn"
		return row
	}
	row.auth = "backup"
	row.action = "OK: fallback only"
	row.issue = "none: emergency fallback"
	return row
}

type controlFullTunnelHint struct {
	found     bool
	directive string
	path      string
}

func controlOpenVPNFullTunnelHint(profiles []vpnconfig.Profile) controlFullTunnelHint {
	for _, p := range profiles {
		if !strings.EqualFold(p.Type, "openvpn") || len(p.FullTunnel) == 0 {
			continue
		}
		h := p.FullTunnel[0]
		return controlFullTunnelHint{found: true, directive: h.Directive, path: h.Path}
	}
	return controlFullTunnelHint{}
}

func controlOpenVPNFullTunnelAction(directive string) string {
	if strings.EqualFold(strings.TrimSpace(directive), "redirect-gateway def1") {
		return "Remove redirect-gateway def1 or use split-tunnel profile"
	}
	return "Remove redirect-gateway or use split-tunnel profile"
}

func controlOwnerSplitCoveredByPilot(prefix string, ipv4PilotSplit, ipv6PilotSplit bool) bool {
	if strings.Contains(prefix, ":") {
		return ipv6PilotSplit
	}
	return ipv4PilotSplit
}

func controlOwnerRouteFamily(prefix string) string {
	if strings.Contains(prefix, ":") {
		return "IPv6"
	}
	return "IPv4"
}

func hasPilotSplitRoutes(cfg *config.Config, routes []routediag.Route, left, right string) bool {
	var sawLeft, sawRight bool
	for _, r := range routes {
		if !controlOwnerLooksLikePilot(r.InterfaceAlias, cfg) {
			continue
		}
		switch r.DestinationPrefix {
		case left:
			sawLeft = true
		case right:
			sawRight = true
		}
	}
	return sawLeft && sawRight
}

func controlOwnerLooksLikePilot(name string, cfg *config.Config) bool {
	if name == "" {
		return false
	}
	if cfg != nil && strings.EqualFold(name, cfg.SingBox.TUNInterface) {
		return true
	}
	lower := strings.ToLower(name)
	return strings.Contains(lower, "vpn pilot") ||
		strings.Contains(lower, "sing-box") ||
		strings.Contains(lower, "singbox")
}

func controlOwnerShortName(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "karing"):
		return "Karing"
	case strings.Contains(lower, "v2ray"):
		return "v2rayN"
	case strings.Contains(lower, "hiddify"):
		return "Hiddify"
	case strings.Contains(lower, "throne"):
		return "Throne"
	case strings.Contains(lower, "happ"):
		return "Happ"
	case strings.Contains(lower, "openvpn"):
		return "OpenVPN"
	case strings.Contains(lower, "anyconnect") || strings.Contains(lower, "cisco"):
		return "AnyConnect"
	case strings.TrimSpace(name) == "":
		return "owner"
	default:
		return truncateTail(name, 18)
	}
}

func bestRouteKeys(routes []routediag.Route) map[string]bool {
	best := map[string]routediag.Route{}
	for _, r := range routes {
		cur, ok := best[r.DestinationPrefix]
		if !ok || r.TotalMetric() < cur.TotalMetric() {
			best[r.DestinationPrefix] = r
		}
	}
	out := map[string]bool{}
	for _, r := range best {
		out[routeKey(r)] = true
	}
	return out
}

func routeKey(r routediag.Route) string {
	return fmt.Sprintf("%s/%d/%s", r.DestinationPrefix, r.InterfaceIndex, r.InterfaceAlias)
}

func controlSnapshotBorder(m model) color.Color {
	if m.controlSnapshotErr != "" {
		return borderWarn
	}
	routes := sortedOwnerRoutes(controlSnapshotOwnerRoutes(m.controlSnapshot))
	for _, row := range controlOwnerRows(m.cfg, routes, m.controlVPNProfiles) {
		if row.severity == "warn" {
			return borderWarn
		}
	}
	if len(controlDNSOwnerFindings(m.cfg, m.controlSnapshot)) > 0 {
		return borderWarn
	}
	if len(routes) > 0 {
		return borderOK
	}
	return borderDim
}

func controlActionsBorder(targets []control.MetricChange, disableTargets []control.DisableAdapterTarget, enableTargets []control.EnableAdapterTarget) color.Color {
	if len(targets) > 0 || len(disableTargets) > 0 || len(enableTargets) > 0 {
		return borderWarn
	}
	return borderOK
}

func controlBootstrapBorder(cfg *config.Config, endpoints []bootstrapdiag.Endpoint) color.Color {
	for _, ep := range endpoints {
		if bootstrapStatus(cfg, ep) == "missing" {
			return borderWarn
		}
	}
	if len(endpoints) > 0 {
		return borderOK
	}
	return borderDim
}

func bootstrapStatus(cfg *config.Config, ep bootstrapdiag.Endpoint) string {
	if ep.Covered {
		return "direct"
	}
	if cfg != nil && cfg.Routing.AutoBootstrap && !bootstrapdiag.Covered(cfg, ep.Host) {
		return "auto"
	}
	if cfg != nil && bootstrapdiag.Covered(cfg, ep.Host) {
		return "policy"
	}
	return "missing"
}

func limitBootstrapEndpoints(in []bootstrapdiag.Endpoint, n int) []bootstrapdiag.Endpoint {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func limitDNSRows(in []routediag.DNSInterface, n int) []routediag.DNSInterface {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func limitProcesses(in []routediag.ProcessInfo, n int) []routediag.ProcessInfo {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func limitServices(in []routediag.ServiceInfo, n int) []routediag.ServiceInfo {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func limitPorts(in []discover.Port, n int) []discover.Port {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func limitNRPT(in []routediag.NRPTRule, n int) []routediag.NRPTRule {
	if len(in) <= n {
		return in
	}
	return in[:n]
}

func vpnRelevantPorts(ports []discover.Port) []discover.Port {
	var out []discover.Port
	for _, p := range ports {
		name := strings.ToLower(p.ProcessName)
		if p.Port == 10808 || p.Port == 3067 ||
			strings.Contains(name, "karing") ||
			strings.Contains(name, "v2ray") ||
			strings.Contains(name, "xray") ||
			strings.Contains(name, "hiddify") ||
			strings.Contains(name, "throne") ||
			strings.Contains(name, "happ") {
			out = append(out, p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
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
