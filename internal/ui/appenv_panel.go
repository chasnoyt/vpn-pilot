package ui

import (
	"fmt"
	"strconv"
	"strings"

	"singbox-watchdog/internal/discover"
)

// App-env master (left) / detail (right) column widths.
const (
	aeCursorW        = 2   // "> "
	aeLabelW         = 18  // "python ×7 (same)" capped
	aeVarsW          = 5   // var count
	aeVarW           = 20  // detail: env var name
	aeValueW         = 24  // detail: redacted value / :port
	aeMinTwoColW     = 104 // below this, stack master over detail
	appEnvGroupLimit = 14  // master rows before "+N more"
)

// renderAppEnvPanel is the per-process network-env surface, split master/detail:
// the LEFT list picks a program (running instances with identical env folded
// into one row), the RIGHT block shows that program's env vars. This removes the
// process-name duplication of a flat table and answers "changed HTTP_PROXY but
// the app still uses the old one" — the value is what the process holds in
// memory now, not what the registry says. Cursor: ↑/↓ or j/k.
//
// Read-only: env of a running process cannot be changed without code injection.
// The fix is always "restart the app" (to inherit new user/machine env) or
// change the user/machine scope — surfaced as an advisory, not an in-place edit.
func (m model) renderAppEnvPanel(width int) string {
	const base = " App network env (per-process proxy vars) "
	if m.transparencyAt.IsZero() && !m.transparencyBusy {
		return boxed(base, dimStyle.Render("Reading process environment blocks..."), borderDim, width)
	}
	info := m.appEnv
	if len(info.Vars) == 0 {
		title := appEnvTitle(m)
		body := stStyleOK.Render("No proxy/CA/bypass env var set on any scanned network app.") + "\n" +
			dimStyle.Render(appEnvScanFootnote(info))
		return boxed(title, body, borderDim, width)
	}

	ports := pilotLocalProxyPorts(m.cfg, m.activeProfile)
	conflicts := appEnvConflictPIDs(info.Vars)
	groups := groupAppEnv(info.Vars, ports, conflicts)
	sel := m.resolveAppEnvSelection(groups)

	anyWarn := false
	for _, g := range groups {
		if g.sev >= 2 {
			anyWarn = true
			break
		}
	}

	if width < aeMinTwoColW {
		// Narrow terminal: stack the two blocks vertically.
		left := m.renderAppEnvMaster(width, groups, sel, info, anyWarn)
		right := m.renderAppEnvDetail(width, groups[sel], ports, conflicts)
		return left + "\n" + right
	}
	leftW := appEnvLeftWidth(width)
	return renderTwoColumns(width, leftW,
		m.renderAppEnvMaster(leftW, groups, sel, info, anyWarn),
		m.renderAppEnvDetail(width-leftW-2, groups[sel], ports, conflicts),
	)
}

// appEnvLeftWidth sizes the master list — enough for "python ×7 (same)" + count
// + badge, capped so the detail block keeps the majority of the width.
func appEnvLeftWidth(width int) int {
	w := width * 40 / 100
	if w < 34 {
		w = 34
	}
	if w > 48 {
		w = 48
	}
	return w
}

func appEnvTitle(m model) string {
	if m.transparencyAt.IsZero() {
		return " App network env (per-process proxy vars) "
	}
	return " App network env · " + m.transparencyAt.Format("15:04:05") + " "
}

// renderAppEnvMaster draws the left program list: one row per folded group with
// a cursor, var count, and worst-verdict badge, followed by scan/quirk notes.
func (m model) renderAppEnvMaster(width int, groups []appEnvGroup, sel int, info discover.AppEnvInfo, anyWarn bool) string {
	innerW := maxInt(1, width-4)
	lines := []string{headerStyle.Render(
		padRight("", aeCursorW) + padRight("PROGRAM", aeLabelW) + padRight("VARS", aeVarsW) + "STATE")}

	shown := groups
	extra := 0
	if len(shown) > appEnvGroupLimit {
		extra = len(shown) - appEnvGroupLimit
		shown = shown[:appEnvGroupLimit]
	}
	for i, g := range shown {
		cursor := "  "
		label := truncateTail(g.Label(), aeLabelW-1)
		if i == sel {
			cursor = "> "
			label = popupSelectedStyle.Render(padRight(label, aeLabelW-1))
		}
		lines = append(lines,
			cursor+padRight(label, aeLabelW)+
				padRight(strconv.Itoa(len(g.Vars)), aeVarsW)+
				appEnvGroupBadgeFor(g))
	}
	if extra > 0 {
		lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more program(s)", extra)))
	}

	lines = append(lines, "", dimStyle.Render(truncateTail(appEnvScanFootnote(info), innerW)))
	if anyWarn {
		lines = append(lines, lvlWarnStyle.Render(truncateTail(
			"✗ a bypass/ignored value routes an app around sing-box — restart it after fixing its env.", innerW)))
	}
	for _, e := range info.Errors {
		lines = append(lines, dimStyle.Render(truncateTail("err  "+e, innerW)))
	}

	border := borderDim
	if anyWarn {
		border = borderWarn
	}
	return boxed(appEnvTitle(m), strings.Join(lines, "\n"), border, width)
}

// renderAppEnvDetail draws the right block: the selected program's env vars
// (VAR / VALUE / VERDICT), the PIDs it folds, and any per-var quirk notes.
func (m model) renderAppEnvDetail(width int, g appEnvGroup, ports map[int]bool, conflicts map[uint32]bool) string {
	innerW := maxInt(1, width-4)
	title := " " + g.Name + " "
	if g.Collapsed() {
		title = " " + g.Name + " ×" + strconv.Itoa(len(g.PIDs)) + " "
	}

	lines := []string{headerStyle.Render(
		padRight("VAR", aeVarW) + padRight("VALUE", aeValueW) + "VERDICT")}

	selSev := 0
	var notes []string
	for _, v := range g.Vars {
		cell, sev := m.appEnvVerdictCell(v, ports, conflicts[v.PID])
		if sev > selSev {
			selSev = sev
		}
		lines = append(lines,
			padRight(truncateTail(v.Name, aeVarW-1), aeVarW)+
				padRight(truncateTail(appEnvDisplayValue(v), aeValueW-1), aeValueW)+
				cell)
		if v.Note != "" {
			notes = append(notes, "note  "+v.Name+": "+v.Note)
		}
	}

	lines = append(lines, "")
	lines = append(lines, dimStyle.Render(truncateTail("PIDs  "+joinPIDs(g.PIDs), innerW)))
	for _, n := range notes {
		lines = append(lines, dimStyle.Render(truncateTail(n, innerW)))
	}

	border := borderDim
	if selSev >= 2 {
		border = borderWarn
	}
	return boxed(title, strings.Join(lines, "\n"), border, width)
}

func joinPIDs(pids []uint32) string {
	parts := make([]string, 0, len(pids))
	for _, p := range pids {
		parts = append(parts, strconv.Itoa(int(p)))
	}
	return strings.Join(parts, ", ")
}

// appEnvGroupBadgeFor renders the master-row worst-verdict badge from the
// group's precomputed severity.
func appEnvGroupBadgeFor(g appEnvGroup) string {
	switch {
	case g.sev >= 2:
		return lvlWarnStyle.Render(truncateTail(g.badge, 18))
	case g.sev == 1:
		return stStyleOK.Render("✓ Pilot")
	default:
		return dimStyle.Render("· info")
	}
}

// appEnvVerdictSpec returns the styleless verdict text + severity (2 warn,
// 1 pilot-ok, 0 neutral) for one env var. No lipgloss, no port-name lookup, so
// the master badge and severity sort can share it with the detail cell.
func appEnvVerdictSpec(v discover.AppEnvVar, ports map[int]bool, conflict bool) (string, int) {
	if v.Ignored {
		return "⚠ ignored by app", 2
	}
	switch v.Class {
	case discover.ClassProxy:
		if conflict {
			return "⚠ conflicts w/ other var", 2
		}
		if host, port, ok := splitProxyServer(v.Value); ok && isLocalHost(host) && ports[port] {
			return "✓ → Pilot", 1
		}
		return "✗ bypass — not Pilot", 2
	case discover.ClassBypass:
		return "bypass list (info)", 0
	case discover.ClassCABundle:
		return "CA trust override", 0
	case discover.ClassEndpoint:
		return "service endpoint", 0
	case discover.ClassOption:
		if strings.Contains(strings.ToLower(v.Value), "proxyhost") {
			return "⚠ proxy in JVM opts", 2
		}
		return "runtime options", 0
	default:
		return "—", 0
	}
}

// appEnvVerdictCell is the styled detail-table verdict, which unlike the
// styleless spec names the matched Pilot port ("✓ → Pilot (<name>)").
func (m model) appEnvVerdictCell(v discover.AppEnvVar, ports map[int]bool, conflict bool) (string, int) {
	text, sev := appEnvVerdictSpec(v, ports, conflict)
	if sev == 1 {
		if _, port, ok := splitProxyServer(v.Value); ok {
			text = "✓ → Pilot (" + valueOrDash(m.pilotPortName(port)) + ")"
		}
	}
	switch sev {
	case 2:
		return lvlWarnStyle.Render(text), sev
	case 1:
		return stStyleOK.Render(text), sev
	default:
		return dimStyle.Render(text), sev
	}
}

// appEnvDisplayValue shows a proxy value with a loopback host collapsed to
// ":port" (matching the OS system-proxy table); non-proxy values show verbatim.
func appEnvDisplayValue(v discover.AppEnvVar) string {
	if v.Class == discover.ClassProxy {
		return displayProxyTarget(v.Value)
	}
	return v.Value
}

// appEnvConflictPIDs returns PIDs whose proxy-class vars resolve to more than
// one distinct host:port target — a per-process misconfiguration where, say,
// HTTP_PROXY and ALL_PROXY disagree.
func appEnvConflictPIDs(vars []discover.AppEnvVar) map[uint32]bool {
	targets := map[uint32]map[string]bool{}
	for _, v := range vars {
		if v.Class != discover.ClassProxy {
			continue
		}
		host, port, ok := splitProxyServer(v.Value)
		if !ok {
			continue
		}
		key := host + ":" + strconv.Itoa(port)
		if targets[v.PID] == nil {
			targets[v.PID] = map[string]bool{}
		}
		targets[v.PID][key] = true
	}
	out := map[uint32]bool{}
	for pid, set := range targets {
		if len(set) > 1 {
			out[pid] = true
		}
	}
	return out
}

// appEnvScanFootnote summarises the scan coverage: how many catalog apps were
// read and how many could not be (protected / raced).
func appEnvScanFootnote(info discover.AppEnvInfo) string {
	if info.Scanned == 0 {
		return "No known network apps (git, curl, go, node, python, java, docker, ...) are running."
	}
	s := fmt.Sprintf("Scanned %d app(s); live in-memory env (restart to pick up new proxy env).", info.Scanned)
	if info.NoAccess > 0 {
		s += fmt.Sprintf(" %d unreadable (protected).", info.NoAccess)
	}
	return s
}
