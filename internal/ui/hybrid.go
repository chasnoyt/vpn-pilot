package ui

import (
	"fmt"
	"strconv"
	"strings"

	"charm.land/lipgloss/v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/routediag"
)

// Tree of the Lenses tab: the routing owner and each client as nodes, plus a
// one-line detail strip for the focused one. See model.hybridTreeNodes.

// hybridDrawer is what the detail strip shows for a node.
type hybridDrawer struct {
	observed string
	// action is the one confident fix. Empty + level>=warn means the honest
	// "no single fix" mode; empty + healthy means "no action needed".
	action string
}

type hybridNode struct {
	id       string
	label    string
	badge    string
	level    events.Severity // cfgLevelInfo / cfgLevelWarn / cfgLevelError
	children []hybridNode
	drawer   hybridDrawer
}

// hybridViewState is the tab's view cursor: which row is focused, what is
// collapsed, the problems filter, and the lens.
type hybridViewState struct {
	focus        int
	collapsed    map[string]bool
	problemsOnly bool
	lens         int
	// activeBlock is the focused block on the Lenses tab (two-tier block
	// navigation). Zero value lensBlkTree means the tree is active.
	activeBlock int
}

// Lenses-tab navigable blocks (two-tier: Tab/←→ between blocks, ↑↓ within).
const (
	lensBlkTree = iota
	lensBlkLogs
	lensBlockCount
)

// ---- real data builder (on the production model) ---------------------------

// hybridTreeNodes builds the system tree from the real model state: the
// sing-box routing owner, then each configured client, with live adapter/port
// observation as the badge and the detail strip. Pure function of the model.
func (m model) hybridTreeNodes() []hybridNode {
	nodes := []hybridNode{m.hybridSingboxNode()}
	for _, c := range m.clients {
		nodes = append(nodes, m.hybridClientNode(c))
	}
	return nodes
}

func (m model) hybridSingboxNode() hybridNode {
	tunIf := ""
	if m.cfg != nil {
		tunIf = strings.TrimSpace(m.cfg.SingBox.TUNInterface)
	}
	ownerAlias, ownerMetric, hasOwner := defaultRouteOwner(m.controlSnapshot)
	owns := hasOwner && tunIf != "" && strings.EqualFold(strings.TrimSpace(ownerAlias), tunIf)

	badge, level := "OWNS DEFAULT", cfgLevelInfo
	if !owns {
		badge, level = "NOT OWNER", cfgLevelWarn
	}

	var kids []hybridNode
	if tunIf != "" {
		if a, ok := findAdapter(m.controlSnapshot, tunIf); ok {
			kids = append(kids, leafNode("sb-tun", "tun "+tunIf, upDownBadge(a.Up), levelFromUp(a.Up),
				hybridDrawer{observed: "Status " + a.Status}))
		} else {
			kids = append(kids, leafNode("sb-tun", "tun "+tunIf, "not present", cfgLevelWarn,
				hybridDrawer{observed: "interface not enumerated → sing-box likely not running"}))
		}
	}
	for _, p := range m.controlPorts {
		if !isSingboxPort(p) {
			continue
		}
		kids = append(kids, leafNode("sb-port-"+strconv.Itoa(p.Port),
			"listen :"+strconv.Itoa(p.Port), valueOrDash(p.ProcessName), cfgLevelInfo,
			hybridDrawer{observed: "held by " + valueOrDash(p.ProcessName)}))
	}

	observed := "no default route observed"
	if hasOwner {
		observed = fmt.Sprintf("default route owned by %q (metric %d)", ownerAlias, ownerMetric)
	}
	action := ""
	if !owns {
		action = "make sing-box the route owner: start/restart it [o]"
	}
	return hybridNode{
		id: "sing-box", label: "sing-box (routing owner)", badge: badge, level: level, children: kids,
		drawer: hybridDrawer{
			observed: observed,
			action:   action,
		},
	}
}

func (m model) hybridClientNode(c ClientRow) hybridNode {
	st := m.clientState[c.Name].kind
	up := stateIsHealthy(st)
	frozen := st == events.Frozen
	typ := strings.ToLower(strings.TrimSpace(c.Type))

	badge, level := "DOWN", cfgLevelWarn
	switch {
	case up:
		badge, level = "UP", cfgLevelInfo
	case frozen:
		badge, level = "FROZEN", cfgLevelError
	}
	if !up && c.Name == m.defaultRouteClient() {
		level = cfgLevelError // a down default-route target is the worst case
	}

	var kids []hybridNode
	var observed string
	switch typ {
	case "tunnel":
		if a, ok := findAdapter(m.controlSnapshot, c.Adapter); ok {
			kids = append(kids, leafNode("ad-"+c.Name, "adapter "+c.Adapter, adapterStatusBadge(a), levelFromUp(a.Up),
				hybridDrawer{observed: "Status " + a.Status}))
			observed = "adapter " + c.Adapter + " " + adapterStatusBadge(a)
		} else {
			kids = append(kids, leafNode("ad-"+c.Name, "adapter "+c.Adapter, "not present", cfgLevelWarn,
				hybridDrawer{observed: "not enumerated by the OS"}))
			observed = "adapter " + c.Adapter + " not present"
		}
	case "proxy":
		if pn, ok := portListening(m.controlPorts, c.Port); ok {
			kids = append(kids, leafNode("pt-"+c.Name, "port :"+strconv.Itoa(c.Port), "LISTEN "+valueOrDash(pn), cfgLevelInfo,
				hybridDrawer{observed: "held by " + valueOrDash(pn)}))
			observed = fmt.Sprintf("port %d listening (%s)", c.Port, valueOrDash(pn))
		} else {
			kids = append(kids, leafNode("pt-"+c.Name, "port :"+strconv.Itoa(c.Port), "not listening", cfgLevelWarn,
				hybridDrawer{observed: "no LISTEN on this port"}))
			observed = fmt.Sprintf("port %d not listening", c.Port)
		}
	default:
		observed = "no watch surface configured"
	}

	action := ""
	if !up {
		action = strings.TrimSpace(config.DisplayClientHint(c.Hint))
		if action == "" {
			action = defaultHint(c)
		}
	}

	return hybridNode{
		id: "client:" + c.Name, label: c.Name, badge: badge, level: level, children: kids,
		drawer: hybridDrawer{
			observed: observed,
			action:   action,
		},
	}
}

// ---- snapshot helpers ------------------------------------------------------

func defaultRouteOwner(snap routediag.Snapshot) (alias string, metric int, ok bool) {
	best := -1
	for _, r := range snap.DefaultRoutes {
		if !ok || r.TotalMetric() < best {
			alias, best, ok = r.InterfaceAlias, r.TotalMetric(), true
		}
	}
	return alias, best, ok
}

func findAdapter(snap routediag.Snapshot, name string) (discover.Adapter, bool) {
	name = strings.TrimSpace(name)
	if name == "" {
		return discover.Adapter{}, false
	}
	for _, a := range snap.Adapters {
		if strings.EqualFold(strings.TrimSpace(a.Name), name) {
			return a, true
		}
	}
	return discover.Adapter{}, false
}

func portListening(ports []discover.Port, port int) (string, bool) {
	if port == 0 {
		return "", false
	}
	for _, p := range ports {
		if p.Port == port {
			return p.ProcessName, true
		}
	}
	return "", false
}

func isSingboxPort(p discover.Port) bool {
	name := strings.ToLower(p.ProcessName)
	if strings.Contains(name, "sing") {
		return true
	}
	return p.Port == 9090 || p.Port == 18080
}

func adapterStatusBadge(a discover.Adapter) string {
	if a.Up {
		return "UP"
	}
	return "DOWN"
}

func upDownBadge(up bool) string {
	if up {
		return "UP"
	}
	return "DOWN"
}

func levelFromUp(up bool) events.Severity {
	if up {
		return cfgLevelInfo
	}
	return cfgLevelWarn
}

func leafNode(id, label, badge string, level events.Severity, d hybridDrawer) hybridNode {
	return hybridNode{id: id, label: label, badge: badge, level: level, drawer: d}
}

// ---- shared tree/drawer primitives (free functions) ------------------------

func hybridHasProblem(n hybridNode) bool {
	if n.level >= cfgLevelWarn {
		return true
	}
	for _, c := range n.children {
		if hybridHasProblem(c) {
			return true
		}
	}
	return false
}

func hybridLevelStyle(level events.Severity) lipgloss.Style {
	switch {
	case level >= cfgLevelError:
		return lvlErrStyle
	case level >= cfgLevelWarn:
		return lvlWarnStyle
	default:
		return dimStyle
	}
}

type hybridRow struct {
	node     hybridNode
	depth    int
	hasKids  bool
	expanded bool
}

func hybridVisibleRows(nodes []hybridNode, vs hybridViewState) []hybridRow {
	var out []hybridRow
	var walk func(ns []hybridNode, depth int)
	walk = func(ns []hybridNode, depth int) {
		for _, n := range ns {
			if vs.problemsOnly && !hybridHasProblem(n) {
				continue
			}
			hasKids := len(n.children) > 0
			expanded := hasKids && !vs.collapsed[n.id]
			if vs.problemsOnly && hasKids {
				expanded = true
			}
			out = append(out, hybridRow{node: n, depth: depth, hasKids: hasKids, expanded: expanded})
			if expanded {
				walk(n.children, depth+1)
			}
		}
	}
	walk(nodes, 0)
	return out
}

func focusedHybridNode(rows []hybridRow, focus int) hybridNode {
	if len(rows) == 0 {
		return hybridNode{}
	}
	return rows[clampIndex(focus, len(rows))].node
}

func hybridGlyph(r hybridRow) string {
	ascii := shouldUseASCIIGlyphs()
	switch {
	case !r.hasKids:
		if ascii {
			return "-"
		}
		return "↳"
	case r.expanded:
		if ascii {
			return "v"
		}
		return "▾"
	default:
		if ascii {
			return ">"
		}
		return "▸"
	}
}

func hybridTreeRowLine(r hybridRow, focused bool, width int) string {
	avail := maxInt(12, width-2)
	prefix := strings.Repeat("  ", r.depth) + hybridGlyph(r) + " "
	maxLabel := avail - lipgloss.Width(prefix) - lipgloss.Width(r.node.badge) - 1
	if maxLabel < 6 {
		maxLabel = 6
	}
	lab := truncateTail(r.node.label, maxLabel)
	gap := avail - lipgloss.Width(prefix) - lipgloss.Width(lab) - lipgloss.Width(r.node.badge)
	if gap < 1 {
		gap = 1
	}
	plain := prefix + lab + strings.Repeat(" ", gap) + r.node.badge
	if focused {
		// Selection is shown by the focus highlight only — no ">" pointer, so
		// the tree indentation stays aligned across focused/unfocused rows.
		return focusStyle.Render(plain)
	}
	return prefix + lab + strings.Repeat(" ", gap) + hybridLevelStyle(r.node.level).Render(r.node.badge)
}

func hybridTreeTitle(vs hybridViewState) string {
	if vs.problemsOnly {
		return " System · problems [f=all] "
	}
	return " System · all [f=problems] "
}

func renderHybridTreePane(nodes []hybridNode, vs hybridViewState, width int, active bool) string {
	rows := hybridVisibleRows(nodes, vs)
	lines := make([]string, 0, len(rows)+1)
	if len(rows) == 0 {
		lines = append(lines, stStyleOK.Render("No problems — system healthy."))
	}
	border := borderDim
	for i, r := range rows {
		lines = append(lines, hybridTreeRowLine(r, i == vs.focus, width-4))
		if r.node.level >= cfgLevelError {
			border = borderErr
		} else if r.node.level >= cfgLevelWarn && border != borderErr {
			border = borderWarn
		}
	}
	if active {
		border = colAccent // block-nav: active block wins over the level border
	}
	return boxed(hybridTreeTitle(vs), strings.Join(lines, "\n"), border, width)
}

var hybridLensNames = []string{"Traffic", "Owners", "DNS", "OSI"}

func renderHybridLensBar(lens, width int) string {
	var parts []string
	for i, name := range hybridLensNames {
		style := lipgloss.NewStyle().Padding(0, 1).Foreground(colDim)
		if i == lens {
			style = style.Bold(true).Background(colAccent).Foreground(lipgloss.Color("#FFFFFF"))
		}
		parts = append(parts, style.Render(name))
	}
	bar := strings.Join(parts, " ")
	return lipgloss.NewStyle().Width(width).Background(lipgloss.Color("#0B1118")).
		Render(padRight(clampVisibleWidth(" "+bar+"   [g] cycle lens", width), width))
}

func renderHybridDrawerStrip(n hybridNode, width int) string {
	act := strings.TrimSpace(n.drawer.action)
	tail := dimStyle.Render("no single fix — open node for structure")
	if act != "" {
		tail = stStyleOK.Render("▶ " + act)
	} else if n.level < cfgLevelWarn {
		tail = dimStyle.Render("healthy")
	}
	line := headerStyle.Render(n.label) + dimStyle.Render(" · ") +
		hybridLevelStyle(n.level).Render(n.badge) + dimStyle.Render(" · ") +
		truncateTail(n.drawer.observed, maxInt(8, width/3)) + dimStyle.Render(" · ") + tail
	return boxed(" Detail (focused node) ", truncateTail(line, maxInt(10, width-4)), borderWarn, width)
}

func renderHybridLensesCore(nodes []hybridNode, vs hybridViewState, width int) string {
	rows := hybridVisibleRows(nodes, vs)
	node := focusedHybridNode(rows, vs.focus)
	parts := []string{renderHybridLensBar(vs.lens, width)}
	if vs.lens != 1 {
		parts = append(parts, dimStyle.Render(truncateTail(
			fmt.Sprintf("  (%s lens — same nodes, reprojected; the Owners lens carries the live tree below)", hybridLensNames[vs.lens]),
			maxInt(10, width-2))))
	}
	parts = append(parts, renderHybridTreePane(nodes, vs, width, vs.activeBlock == lensBlkTree), renderHybridDrawerStrip(node, width))
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}
