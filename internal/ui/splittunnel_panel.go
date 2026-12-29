package ui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"singbox-watchdog/internal/config"
)

// splitTunnelSaveFunc abstracts wizard.Save so tests can inject a stub.
type splitTunnelSaveFunc func(*config.Config, string) (string, error)

// splitTunnelDoneMsg signals exit from the split-tunnel editor. Saved=true
// means cfg has been written to disk and the orchestrator should reload the
// active profile (handled in handleSplitTunnelDone).
type splitTunnelDoneMsg struct {
	Saved      bool
	Cancelled  bool
	BackupPath string
}

type splitTunnelItemKind int

const (
	splitItemRule splitTunnelItemKind = iota
	splitItemAccessGroup
)

// splitTunnelItem represents one editable row: either a routing.rules[] entry
// or an access_groups[<key>] bundle. The match labels are derived once and are
// read-only — the editor never lets the user edit them, only cycle the
// outbound.
type splitTunnelItem struct {
	kind        splitTunnelItemKind
	ruleIdx     int    // splitItemRule: index into cfg.Routing.Rules
	groupKey    string // splitItemAccessGroup: key into cfg.AccessGroups
	label       string
	matchDetail string
	original    string // outbound at popup-open (for "modified" hint)
	outbound    string // staged outbound (left/right cycle this)
}

// splitTunnelModel is the Bubble Tea sub-model. It edits in-memory only; the
// cfg field is touched solely at save() time, so cancelling discards changes
// even though we keep a pointer to the live model's cfg.
type splitTunnelModel struct {
	width, height int

	cfg      *config.Config
	savePath string
	saveFn   splitTunnelSaveFunc

	items           []splitTunnelItem
	cursor          int
	outboundOptions []string // direct + block + via:<client> for every cfg.Clients
	err             string
	backupPath      string
	savedAt         time.Time
}

// newSplitTunnelModel builds the editor bound to cfg. Caller must ensure cfg
// is non-nil and savePath is set; the model itself stays well-defined in
// degenerate cases (empty Clients, no rules) so it can render a "nothing to
// edit" hint.
func newSplitTunnelModel(cfg *config.Config, savePath string, saveFn splitTunnelSaveFunc) *splitTunnelModel {
	m := &splitTunnelModel{
		cfg:      cfg,
		savePath: savePath,
		saveFn:   saveFn,
	}
	m.refresh()
	return m
}

func (m *splitTunnelModel) refresh() {
	m.outboundOptions = splitTunnelOutboundOptions(m.cfg)
	m.items = splitTunnelCollectItems(m.cfg)
	if m.cursor >= len(m.items) {
		m.cursor = len(m.items) - 1
	}
	if m.cursor < 0 {
		m.cursor = 0
	}
}

// splitTunnelOutboundOptions returns the fixed set of outbound choices the
// editor offers: direct, block, and one via:<client> per defined client. The
// list is sorted by client name so the cycle order is stable across saves.
func splitTunnelOutboundOptions(cfg *config.Config) []string {
	opts := []string{"direct", "block"}
	if cfg == nil {
		return opts
	}
	names := make([]string, 0, len(cfg.Clients))
	for name := range cfg.Clients {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, n := range names {
		opts = append(opts, "via:"+n)
	}
	return opts
}

// splitTunnelCollectItems flattens cfg into one row per editable target. Rules
// come first in their YAML order (priority matters in routing); access_groups
// follow in alphabetical order for stable rendering.
func splitTunnelCollectItems(cfg *config.Config) []splitTunnelItem {
	if cfg == nil {
		return nil
	}
	items := make([]splitTunnelItem, 0, len(cfg.Routing.Rules)+len(cfg.AccessGroups))
	for i, r := range cfg.Routing.Rules {
		label, detail := splitTunnelRuleLabel(i, r)
		items = append(items, splitTunnelItem{
			kind:        splitItemRule,
			ruleIdx:     i,
			label:       label,
			matchDetail: detail,
			original:    r.Outbound,
			outbound:    r.Outbound,
		})
	}
	names := make([]string, 0, len(cfg.AccessGroups))
	for name := range cfg.AccessGroups {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		g := cfg.AccessGroups[name]
		label, detail := splitTunnelGroupLabel(name, g)
		items = append(items, splitTunnelItem{
			kind:        splitItemAccessGroup,
			groupKey:    name,
			label:       label,
			matchDetail: detail,
			original:    normalizeOutboundForCycle(g.Via),
			outbound:    normalizeOutboundForCycle(g.Via),
		})
	}
	return items
}

func splitTunnelRuleLabel(idx int, r config.RouteRule) (string, string) {
	parts := []string{}
	if len(r.Match.DomainSuffix) > 0 {
		parts = append(parts, "domain "+strings.Join(r.Match.DomainSuffix, ", "))
	}
	if len(r.Match.IPCidr) > 0 {
		parts = append(parts, "cidr "+strings.Join(r.Match.IPCidr, ", "))
	}
	if len(r.Match.GeoIP) > 0 {
		parts = append(parts, "geoip "+strings.Join(r.Match.GeoIP, ", "))
	}
	if len(r.Match.ProcessName) > 0 {
		parts = append(parts, "process "+strings.Join(r.Match.ProcessName, ", "))
	}
	if len(parts) == 0 {
		parts = append(parts, "any")
	}
	return fmt.Sprintf("rule %d", idx+1), strings.Join(parts, "; ")
}

func splitTunnelGroupLabel(name string, g config.AccessGroup) (string, string) {
	parts := []string{}
	if len(g.Domains) > 0 {
		parts = append(parts, fmt.Sprintf("%d domains", len(g.Domains)))
	}
	if len(g.IPCidrs) > 0 {
		parts = append(parts, fmt.Sprintf("%d cidrs", len(g.IPCidrs)))
	}
	if len(g.DNS.Servers) > 0 {
		parts = append(parts, fmt.Sprintf("%d dns", len(g.DNS.Servers)))
	}
	if g.Default {
		parts = append(parts, "default")
	}
	if len(parts) == 0 {
		parts = append(parts, "empty")
	}
	return "group " + name, strings.Join(parts, ", ")
}

// normalizeOutboundForCycle maps the AccessGroup.Via shorthand (where a bare
// client name means via:<name>) to the cycle-list spelling. Routing rules
// already use the canonical "via:<client>" shape, so this is only needed for
// access groups.
func normalizeOutboundForCycle(v string) string {
	v = strings.TrimSpace(v)
	switch v {
	case "", "direct":
		return "direct"
	case "block":
		return "block"
	}
	if strings.HasPrefix(v, "via:") {
		return v
	}
	return "via:" + v
}

func (m *splitTunnelModel) Init() tea.Cmd { return nil }

func (m *splitTunnelModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch t := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = t.Width, t.Height
		return m, nil
	case tea.KeyMsg:
		return m, m.handleKey(t)
	}
	return m, nil
}

func (m *splitTunnelModel) handleKey(msg tea.KeyMsg) tea.Cmd {
	m.err = ""
	switch shortcut(msg) {
	case "esc", "q":
		return splitTunnelDoneCmd(splitTunnelDoneMsg{Cancelled: true})
	case "up", "k":
		m.moveCursor(-1)
	case "down", "j":
		m.moveCursor(1)
	case "left", "h":
		m.cycleOutbound(-1)
	case "right", "l", "tab":
		m.cycleOutbound(1)
	case "d":
		m.setOutbound("direct")
	case "x":
		m.setOutbound("block")
	case "r":
		if m.cursor >= 0 && m.cursor < len(m.items) {
			m.items[m.cursor].outbound = m.items[m.cursor].original
		}
	case "s", "enter":
		return m.save()
	}
	return nil
}

func (m *splitTunnelModel) moveCursor(delta int) {
	if len(m.items) == 0 {
		return
	}
	n := len(m.items)
	m.cursor = ((m.cursor+delta)%n + n) % n
}

func (m *splitTunnelModel) cycleOutbound(delta int) {
	if m.cursor < 0 || m.cursor >= len(m.items) || len(m.outboundOptions) == 0 {
		return
	}
	cur := m.items[m.cursor].outbound
	idx := 0
	for i, o := range m.outboundOptions {
		if o == cur {
			idx = i
			break
		}
	}
	n := len(m.outboundOptions)
	m.items[m.cursor].outbound = m.outboundOptions[((idx+delta)%n+n)%n]
}

func (m *splitTunnelModel) setOutbound(value string) {
	if m.cursor < 0 || m.cursor >= len(m.items) {
		return
	}
	for _, o := range m.outboundOptions {
		if o == value {
			m.items[m.cursor].outbound = value
			return
		}
	}
}

func (m *splitTunnelModel) dirty() bool {
	for _, it := range m.items {
		if it.outbound != it.original {
			return true
		}
	}
	return false
}

func (m *splitTunnelModel) save() tea.Cmd {
	if m.cfg == nil || m.savePath == "" || m.saveFn == nil {
		m.err = "Save path or config not available."
		return nil
	}
	if !m.dirty() {
		return splitTunnelDoneCmd(splitTunnelDoneMsg{Cancelled: true})
	}
	// Apply staged outbounds to cfg in place. Rules use canonical
	// "via:<client>"/"direct"/"block"; access groups historically accept
	// either shape — keep the bare client name for cleaner YAML diff.
	for _, it := range m.items {
		switch it.kind {
		case splitItemRule:
			if it.ruleIdx >= 0 && it.ruleIdx < len(m.cfg.Routing.Rules) {
				m.cfg.Routing.Rules[it.ruleIdx].Outbound = it.outbound
			}
		case splitItemAccessGroup:
			g, ok := m.cfg.AccessGroups[it.groupKey]
			if !ok {
				continue
			}
			g.Via = accessGroupViaForSave(it.outbound)
			m.cfg.AccessGroups[it.groupKey] = g
		}
	}
	backup, err := m.saveFn(m.cfg, m.savePath)
	if err != nil {
		m.err = err.Error()
		return nil
	}
	m.backupPath = backup
	m.savedAt = time.Now()
	return splitTunnelDoneCmd(splitTunnelDoneMsg{Saved: true, BackupPath: backup})
}

// accessGroupViaForSave normalizes the cycle-list spelling back to the YAML
// shape access_groups prefer: bare client name (no "via:" prefix).
// "direct"/"block" pass through unchanged.
func accessGroupViaForSave(v string) string {
	switch v {
	case "direct", "block":
		return v
	}
	return strings.TrimPrefix(v, "via:")
}

func splitTunnelDoneCmd(msg splitTunnelDoneMsg) tea.Cmd {
	return func() tea.Msg { return msg }
}

func (m *splitTunnelModel) View() tea.View {
	v := tea.NewView(m.RenderString())
	v.AltScreen = true
	v.WindowTitle = "Split-tunnel editor"
	return v
}

func (m *splitTunnelModel) RenderString() string {
	w := m.width
	if w <= 0 {
		w = defaultWidth
	}
	h := m.height
	if h <= 0 {
		h = defaultHeight
	}

	parts := []string{
		m.renderHeader(w),
		"",
	}
	if m.cfg != nil && m.cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		parts = append(parts, m.renderManualBanner(w))
		parts = append(parts, "", dimStyle.Render("[esc] back to dashboard"))
		return renderFrameWithFooter(strings.Join(parts, "\n"), "", w, h)
	}
	parts = append(parts, m.renderList(w))
	parts = append(parts, "", m.renderInspector(w))
	if m.err != "" {
		parts = append(parts, "", lvlErrStyle.Render("Error: "+m.err))
	}
	footer := dimStyle.Render(
		"[↑/↓] move  [←/→] cycle outbound  [d] direct  [x] block  " +
			"[r] revert row  [enter/s] save  [esc] cancel",
	)
	return renderFrameWithFooter(strings.Join(parts, "\n"), footer, w, h)
}

func (m *splitTunnelModel) renderHeader(width int) string {
	title := lipgloss.NewStyle().Bold(true).Foreground(colOK).Render(" Split-tunnel editor ")
	mid := dimStyle.Render("rules ") +
		clientColStyle.Render(fmt.Sprintf("%d", splitTunnelRuleCount(m.items))) +
		dimStyle.Render("  groups ") +
		clientColStyle.Render(fmt.Sprintf("%d", splitTunnelGroupCount(m.items)))
	state := stStyleOK.Render("clean")
	if m.dirty() {
		state = lvlWarnStyle.Render("modified")
	}
	gap := width - lipgloss.Width(title) - lipgloss.Width(mid) - lipgloss.Width(state)
	if gap < 2 {
		return title + "  " + mid + "  " + state
	}
	padL := gap / 2
	padR := gap - padL
	return title + strings.Repeat(" ", padL) + mid + strings.Repeat(" ", padR) + state
}

func (m *splitTunnelModel) renderManualBanner(width int) string {
	body := lvlWarnStyle.Render("singbox.config_mode is 'manual' — split-tunnel is owned by the user JSON file.") + "\n" +
		dimStyle.Render("Switch to auto mode via [w] Advanced Wizard to edit routing.rules / access_groups here.")
	return boxed(" Manual mode ", body, borderWarn, width)
}

func (m *splitTunnelModel) renderList(width int) string {
	if len(m.items) == 0 {
		body := dimStyle.Render(
			"No routing.rules[] or access_groups defined in config.yaml.\n" +
				"Add entries there first (or use [r] Routing Master), then re-open this editor.")
		return boxed(" Entries ", body, borderDim, width)
	}
	header := headerStyle.Render(
		padRight("#", 4) +
			padRight("KIND", 8) +
			padRight("LABEL", 12) +
			padRight("MATCH", 38) +
			padRight("OUTBOUND", 16) +
			"STATE",
	)
	rows := []string{header}
	for i, it := range m.items {
		kind := "rule"
		if it.kind == splitItemAccessGroup {
			kind = "group"
		}
		state := stStyleOK.Render("ok")
		if it.outbound != it.original {
			state = lvlWarnStyle.Render("modified")
		}
		line := padRight(fmt.Sprintf("%d", i+1), 4) +
			padRight(kind, 8) +
			padRight(truncateTail(it.label, 11), 12) +
			padRight(truncateTail(it.matchDetail, 37), 38) +
			padRight(truncateTail(splitTunnelOutboundLabel(it.outbound), 15), 16) +
			state
		if i == m.cursor {
			line = focusStyle.Render(padRight(line, maxInt(40, width-4)))
		}
		rows = append(rows, line)
	}
	return boxed(" Entries (read-only matches; only outbound is editable) ", strings.Join(rows, "\n"), borderOK, width)
}

func (m *splitTunnelModel) renderInspector(width int) string {
	if len(m.items) == 0 {
		return ""
	}
	it := m.items[m.cursor]
	lines := []string{
		clientColStyle.Render(it.label),
		"",
		fieldLine("match", truncateTail(it.matchDetail, maxInt(8, width-18)), 10),
		fieldLine("current", splitTunnelOutboundLabel(it.outbound), 10),
		fieldLine("original", splitTunnelOutboundLabel(it.original), 10),
		"",
		headerStyle.Render("Available outbounds (cycle with ←/→)"),
	}
	for _, opt := range m.outboundOptions {
		marker := "  "
		if opt == it.outbound {
			marker = stStyleOK.Render("> ")
		}
		lines = append(lines, marker+splitTunnelOutboundLabel(opt))
	}
	return boxed(" Selected entry ", strings.Join(lines, "\n"), borderWarn, width)
}

func splitTunnelOutboundLabel(o string) string {
	switch o {
	case "", "direct":
		return "direct (no VPN)"
	case "block":
		return "block (drop)"
	}
	if strings.HasPrefix(o, "via:") {
		return "via " + strings.TrimPrefix(o, "via:")
	}
	return o
}

func splitTunnelRuleCount(items []splitTunnelItem) int {
	n := 0
	for _, it := range items {
		if it.kind == splitItemRule {
			n++
		}
	}
	return n
}

func splitTunnelGroupCount(items []splitTunnelItem) int {
	n := 0
	for _, it := range items {
		if it.kind == splitItemAccessGroup {
			n++
		}
	}
	return n
}

func fieldLine(name, value string, labelWidth int) string {
	return dimStyle.Render(padRight(name, labelWidth)) + value
}
