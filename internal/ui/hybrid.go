package ui

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"charm.land/lipgloss/v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/routediag"
)

// Hybrid tree+drawer model. The node/drawer types and the layout renderers are
// production code (reused by the real TUI later); the DATA comes from a real
// model populated by live read-only snapshots (routediag + discover + config),
// never a hardcoded fixture. See model.hybridTreeNodes (the real builder) and
// liveHybridModel (the live populator used by the preview/dump).

type hybridDrawer struct {
	state      string
	role       string
	configured string
	observed   string
	impact     string
	evidence   []string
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

// hybridViewState is the per-format view cursor: which row is focused, what is
// collapsed, the F5 problems filter, and the F4 lens. It is independent of the
// data so the same nodes render in any layout.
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
// observation as the badge and drawer evidence. Pure function of the model —
// works identically for the live preview and (later) the running app.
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
				hybridDrawer{state: adapterStateWord(a), role: "sing-box TUN interface", observed: "Status " + a.Status}))
		} else {
			kids = append(kids, leafNode("sb-tun", "tun "+tunIf, "not present", cfgLevelWarn,
				hybridDrawer{state: "absent", role: "sing-box TUN interface", observed: "interface not enumerated → sing-box likely not running"}))
		}
	}
	for _, p := range m.controlPorts {
		if !isSingboxPort(p) {
			continue
		}
		kids = append(kids, leafNode("sb-port-"+strconv.Itoa(p.Port),
			"listen :"+strconv.Itoa(p.Port), valueOrDash(p.ProcessName), cfgLevelInfo,
			hybridDrawer{state: "listening", role: "sing-box local listener", observed: "held by " + valueOrDash(p.ProcessName)}))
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
			state:      strings.ToLower(m.state.String()),
			role:       "single owner of route + DNS + TUN",
			configured: configuredOwnerLine(m, tunIf),
			observed:   observed,
			impact:     ownerImpact(owns),
			evidence:   ownerEvidence(m.controlSnapshot),
			action:     action,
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
	var observed, impact string
	switch typ {
	case "tunnel":
		if a, ok := findAdapter(m.controlSnapshot, c.Adapter); ok {
			kids = append(kids, leafNode("ad-"+c.Name, "adapter "+c.Adapter, adapterStatusBadge(a), levelFromUp(a.Up),
				hybridDrawer{state: adapterStateWord(a), role: "tunnel adapter", observed: "Status " + a.Status}))
			observed = "adapter " + c.Adapter + " " + adapterStatusBadge(a)
		} else {
			kids = append(kids, leafNode("ad-"+c.Name, "adapter "+c.Adapter, "not present", cfgLevelWarn,
				hybridDrawer{state: "absent", role: "tunnel adapter", observed: "not enumerated by the OS"}))
			observed = "adapter " + c.Adapter + " not present"
		}
	case "proxy":
		if pn, ok := portListening(m.controlPorts, c.Port); ok {
			kids = append(kids, leafNode("pt-"+c.Name, "port :"+strconv.Itoa(c.Port), "LISTEN "+valueOrDash(pn), cfgLevelInfo,
				hybridDrawer{state: "listening", role: "SOCKS/HTTP backend", observed: "held by " + valueOrDash(pn)}))
			observed = fmt.Sprintf("port %d listening (%s)", c.Port, valueOrDash(pn))
		} else {
			kids = append(kids, leafNode("pt-"+c.Name, "port :"+strconv.Itoa(c.Port), "not listening", cfgLevelWarn,
				hybridDrawer{state: "closed", role: "SOCKS/HTTP backend", observed: "no LISTEN on this port"}))
			observed = fmt.Sprintf("port %d not listening", c.Port)
		}
	default:
		observed = "no watch surface configured"
	}

	if !up {
		if c.Name == m.defaultRouteClient() {
			impact = "default-route target degraded — its routed traffic has no live path"
		} else if m.referencedRouteClients()[c.Name] {
			impact = "a routed rule points here — those sites are affected"
		} else {
			impact = "not currently a routed target"
		}
	} else {
		impact = "healthy"
	}

	action := ""
	if !up {
		action = strings.TrimSpace(c.Hint)
		if action == "" {
			action = defaultHint(c)
		}
	}

	return hybridNode{
		id: "client:" + c.Name, label: c.Name, badge: badge, level: level, children: kids,
		drawer: hybridDrawer{
			state:      strings.ToLower(st.String()),
			role:       clientRoleLine(c),
			configured: clientConfiguredLine(c),
			observed:   observed,
			impact:     impact,
			evidence:   clientEvidence(m, c),
			action:     action,
		},
	}
}

// ---- live model populator (real data, read-only) ---------------------------

// liveHybridModel loads the real config and a live read-only snapshot
// (routediag + discover) and derives each client's up/down from observed
// adapter/port presence — the same signal the runtime watchers use. No
// elevation, no mutation, no sing-box required. If config cannot be loaded the
// tree still renders from the OS snapshot (owner + adapters), never faked.
func liveHybridModel() model {
	cmds := make(chan events.Command, 4)
	cfg := loadLiveConfig()
	var m model
	if cfg != nil {
		m = newModelWithProfiles(10, cfg.DefaultProfile, profileClientRowsFromConfig(cfg), cmds)
		m.cfg = cfg
	} else {
		m = newModelWithProfiles(10, "", nil, cmds)
	}
	if m.clientState == nil {
		m.clientState = map[string]clientState{}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	snap, _ := routediag.LiveSnapshot(ctx, 3*time.Second)
	m.controlSnapshot = snap
	m.controlPorts = discover.ListeningPorts()

	tunIf := ""
	if cfg != nil {
		tunIf = strings.TrimSpace(cfg.SingBox.TUNInterface)
	}
	if tunIf != "" && adapterUp(snap, tunIf) {
		m.state = events.Running
	} else {
		m.state = events.Exited
	}

	for _, c := range m.clients {
		up := false
		switch strings.ToLower(strings.TrimSpace(c.Type)) {
		case "tunnel":
			up = adapterUp(snap, c.Adapter)
		case "proxy":
			_, up = portListening(m.controlPorts, c.Port)
		}
		k := events.Exited
		if up {
			k = events.Running
		}
		m.clientState[c.Name] = clientState{kind: k}
	}
	m.startupPhase = loaderPhaseRunning
	return m
}

func loadLiveConfig() *config.Config {
	candidates := []string{}
	if p := strings.TrimSpace(os.Getenv("WATCHDOG_CONFIG")); p != "" {
		candidates = append(candidates, p)
	}
	candidates = append(candidates, "config.yaml", "./config.yaml", "../../config.yaml")
	for _, p := range candidates {
		if cfg, _, err := config.Load(p); err == nil && cfg != nil {
			return cfg
		}
	}
	return nil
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

func adapterUp(snap routediag.Snapshot, name string) bool {
	a, ok := findAdapter(snap, name)
	return ok && a.Up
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

func adapterStateWord(a discover.Adapter) string {
	if a.Up {
		return "up"
	}
	return "down"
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

func configuredOwnerLine(m model, tunIf string) string {
	mode := "auto"
	if m.cfg != nil && m.cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		mode = "manual"
	}
	if tunIf == "" {
		return "config_mode=" + mode
	}
	return "config_mode=" + mode + " · tun_interface=" + tunIf
}

func ownerImpact(owns bool) string {
	if owns {
		return "healthy — all underlay clients consumed through sing-box"
	}
	return "sing-box is NOT the OS default-route owner — traffic may bypass policy"
}

func ownerEvidence(snap routediag.Snapshot) []string {
	var ev []string
	for _, r := range snap.DefaultRoutes {
		ev = append(ev, fmt.Sprintf("route   %s via %s  metric %d", r.DestinationPrefix, r.InterfaceAlias, r.TotalMetric()))
	}
	shown := 0
	for _, d := range snap.DNS {
		if len(d.ServerAddresses) == 0 {
			continue
		}
		ev = append(ev, fmt.Sprintf("dns     %s → %s", d.InterfaceAlias, strings.Join(d.ServerAddresses, ", ")))
		if shown++; shown >= 3 {
			break
		}
	}
	if len(ev) == 0 {
		ev = append(ev, "no route/DNS signal observed")
	}
	return ev
}

func clientRoleLine(c ClientRow) string {
	typ := strings.ToLower(strings.TrimSpace(c.Type))
	switch typ {
	case "tunnel":
		return "tunnel client (underlay)"
	case "proxy":
		return "proxy client (SOCKS/HTTP underlay)"
	default:
		return "client (underlay)"
	}
}

func clientConfiguredLine(c ClientRow) string {
	parts := []string{}
	if rb := strings.TrimSpace(c.RunBy); rb != "" {
		parts = append(parts, "run_by="+rb)
	}
	if t := strings.TrimSpace(c.Type); t != "" {
		parts = append(parts, "type="+t)
	}
	if strings.EqualFold(c.Type, "tunnel") && strings.TrimSpace(c.Adapter) != "" {
		parts = append(parts, "adapter "+strconv.Quote(c.Adapter))
	}
	if strings.EqualFold(c.Type, "proxy") && c.Port != 0 {
		parts = append(parts, "port "+strconv.Itoa(c.Port))
	}
	if len(parts) == 0 {
		return "—"
	}
	return strings.Join(parts, " · ")
}

func clientEvidence(m model, c ClientRow) []string {
	var ev []string
	if strings.EqualFold(c.Type, "tunnel") {
		if a, ok := findAdapter(m.controlSnapshot, c.Adapter); ok {
			ev = append(ev, fmt.Sprintf("adapter %s  %s  (%s)", c.Adapter, adapterStatusBadge(a), valueOrDash(a.Description)))
		} else {
			ev = append(ev, fmt.Sprintf("adapter %s  not present", c.Adapter))
		}
	}
	if strings.EqualFold(c.Type, "proxy") {
		if pn, ok := portListening(m.controlPorts, c.Port); ok {
			ev = append(ev, fmt.Sprintf("port %d  LISTEN  %s", c.Port, valueOrDash(pn)))
		} else {
			ev = append(ev, fmt.Sprintf("port %d  no LISTEN", c.Port))
		}
	}
	if h := strings.TrimSpace(c.Hint); h != "" {
		ev = append(ev, "hint    "+h)
	}
	if len(ev) == 0 {
		ev = append(ev, "no live signal for this client")
	}
	return ev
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

func hybridTopLevel(nodes []hybridNode, problemsOnly bool) []hybridNode {
	if !problemsOnly {
		return nodes
	}
	out := nodes[:0:0]
	for _, n := range nodes {
		if hybridHasProblem(n) {
			out = append(out, n)
		}
	}
	return out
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

func hybridDrawerLines(n hybridNode, width int) []string {
	d := n.drawer
	val := func(s string) string { return truncateTail(s, maxInt(10, width-16)) }
	lines := []string{
		headerStyle.Render(truncateTail(n.label, maxInt(8, width-16))) + "  " + hybridLevelStyle(n.level).Render(n.badge),
		"",
		fieldLine("state", val(d.state), 12),
		fieldLine("role", val(d.role), 12),
	}
	if d.configured != "" {
		lines = append(lines, fieldLine("configured", val(d.configured), 12))
	}
	if d.observed != "" {
		lines = append(lines, fieldLine("observed", val(d.observed), 12))
	}
	if d.impact != "" {
		lines = append(lines, fieldLine("impact", val(d.impact), 12))
	}
	if len(d.evidence) > 0 {
		lines = append(lines, "", headerStyle.Render("evidence"))
		for _, e := range d.evidence {
			lines = append(lines, "  "+truncateTail(e, maxInt(8, width-4)))
		}
	}
	lines = append(lines, "", headerStyle.Render("action"))
	switch {
	case strings.TrimSpace(d.action) != "":
		lines = append(lines, stStyleOK.Render("  ▶ "+truncateTail(d.action, maxInt(8, width-8))))
	case n.level >= cfgLevelWarn:
		lines = append(lines, dimStyle.Render("  no single confident fix — structure shown for diagnosis"))
	default:
		lines = append(lines, dimStyle.Render("  healthy — no action needed"))
	}
	return lines
}

func renderHybridDrawer(n hybridNode, width int) string {
	border := borderDim
	if n.level >= cfgLevelError {
		border = borderErr
	} else if n.level >= cfgLevelWarn {
		border = borderWarn
	}
	return boxed(" Detail ", strings.Join(hybridDrawerLines(n, width), "\n"), border, width)
}

// ---- format core renderers (shared by preview + future production) ---------

func renderHybridMasterDetailCore(nodes []hybridNode, vs hybridViewState, width int) string {
	rows := hybridVisibleRows(nodes, vs)
	node := focusedHybridNode(rows, vs.focus)
	if width >= 110 {
		leftW := (width * 50) / 100
		rightW := width - leftW - 2
		return renderTwoColumns(width, leftW,
			renderHybridTreePane(nodes, vs, leftW, false),
			renderHybridDrawer(node, rightW),
		)
	}
	return lipgloss.JoinVertical(lipgloss.Left,
		renderHybridTreePane(nodes, vs, width, false),
		renderHybridDrawer(node, width),
	)
}

func renderHybridAccordionCore(nodes []hybridNode, vs hybridViewState, width int) string {
	rows := hybridVisibleRows(nodes, vs)
	lines := make([]string, 0, len(rows)+12)
	border := borderDim
	for i, r := range rows {
		lines = append(lines, hybridTreeRowLine(r, i == vs.focus, width-4))
		if r.node.level >= cfgLevelError {
			border = borderErr
		} else if r.node.level >= cfgLevelWarn && border != borderErr {
			border = borderWarn
		}
		if i == vs.focus {
			for _, dl := range hybridDrawerLines(r.node, width-10) {
				lines = append(lines, "     "+dl)
			}
		}
	}
	return boxed(hybridTreeTitle(vs), strings.Join(lines, "\n"), border, width)
}

func renderHybridColumnsCore(nodes []hybridNode, vs hybridViewState, width int) string {
	top := hybridTopLevel(nodes, vs.problemsOnly)
	if len(top) == 0 {
		return boxed(" Columns ", stStyleOK.Render("No problems — system healthy."), borderDim, width)
	}
	idxA := clampIndex(vs.focus, len(top))
	active := top[idxA]

	colAW := (width * 30) / 100
	colBW := (width * 30) / 100
	colCW := width - colAW - colBW - 4

	var aLines []string
	for i, n := range top {
		row := hybridRow{node: n, hasKids: len(n.children) > 0, expanded: i == idxA}
		aLines = append(aLines, hybridTreeRowLine(row, i == idxA, colAW-4))
	}
	colA := boxed(" Owners ", strings.Join(aLines, "\n"), borderDim, colAW)

	var bLines []string
	if len(active.children) == 0 {
		bLines = append(bLines, dimStyle.Render("(no children)"))
	}
	for _, c := range active.children {
		bLines = append(bLines, hybridTreeRowLine(hybridRow{node: c}, false, colBW-4))
	}
	colB := boxed(" "+truncateTail(active.label, maxInt(6, colBW-6))+" ", strings.Join(bLines, "\n"), borderDim, colBW)

	colC := renderHybridDrawer(active, colCW)

	return lipgloss.JoinHorizontal(lipgloss.Top,
		lipgloss.NewStyle().Width(colAW).Render(colA), "  ",
		lipgloss.NewStyle().Width(colBW).Render(colB), "  ",
		lipgloss.NewStyle().Width(colCW).Render(colC),
	)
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
