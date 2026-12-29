// Package routingmaster is the fast, active-profile routing policy editor.
// It edits only auto-mode high-level routing fields and never controls client
// processes directly.
package routingmaster

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/i18n"
	"singbox-watchdog/internal/keyinput"
)

type SaveFunc func(*config.Config, string) (string, error)

type DoneMsg struct {
	Saved           bool
	ReloadRequested bool
	Cancelled       bool
	BackupPath      string
}

type Snapshot struct {
	ActiveProfile      string
	Clients            []Client
	Discovered         []DiscoveredClient
	Proposals          []Proposal
	PreRoutingWarnings []string
	Scanning           bool
}

type Client struct {
	Name   string
	RunBy  string
	Type   string
	Kind   string
	Source string
	State  string
	Risky  bool
}

type DiscoveredClient struct {
	Name        string
	RunBy       string
	Type        string
	Kind        string
	Status      string
	Signals     []string
	ConfigNames []string
}

type Proposal struct {
	Name   string
	Group  config.AccessGroup
	Source string
}

type step int

const (
	stepDiscover step = iota
	stepDefault
	stepGroups
	stepGroupEdit
	stepReview
)

type groupField int

const (
	fieldName groupField = iota
	fieldTarget
	fieldDomains
	fieldCIDRs
	fieldDNS
)

type groupDraft struct {
	Name    string
	Target  string
	Domains string
	CIDRs   string
	DNS     string
}

type Model struct {
	width, height int

	cfg      *config.Config
	savePath string
	saveFn   SaveFunc

	snapshot Snapshot
	step     step
	err      string

	defaultOptions []string
	defaultIdx     int
	groups         map[string]config.AccessGroup
	groupNames     []string
	groupIdx       int

	edit       groupDraft
	editField  groupField
	editSource string

	backupPath string
	savedAt    time.Time
}

func New(cfg *config.Config, savePath string, snap Snapshot, saveFn SaveFunc) *Model {
	m := &Model{
		cfg:      cfg,
		savePath: savePath,
		saveFn:   saveFn,
		snapshot: snap,
		groups:   copyGroups(cfg),
	}
	if configMode(cfg) == config.SingBoxConfigModeManual {
		return m
	}
	m.refreshDefaultOptions()
	m.refreshGroupNames()
	return m
}

func (m *Model) SetSnapshot(snap Snapshot) {
	m.snapshot = snap
	m.refreshDefaultOptions()
}

func (m *Model) Init() tea.Cmd { return nil }

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch t := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = t.Width, t.Height
		return m, nil
	case tea.KeyMsg:
		return m, m.handleKey(t)
	}
	return m, nil
}

func (m *Model) View() tea.View {
	v := tea.NewView(m.RenderString())
	v.AltScreen = true
	return v
}

func (m *Model) RenderString() string {
	if configMode(m.cfg) == config.SingBoxConfigModeManual {
		return m.renderManual()
	}
	switch m.step {
	case stepDefault:
		return m.renderDefault()
	case stepGroups:
		return m.renderGroups()
	case stepGroupEdit:
		return m.renderGroupEdit()
	case stepReview:
		return m.renderReview()
	default:
		return m.renderDiscover()
	}
}

func (m *Model) handleKey(msg tea.KeyMsg) tea.Cmd {
	if configMode(m.cfg) == config.SingBoxConfigModeManual {
		switch shortcut(msg) {
		case "esc", "q":
			return doneCmd(DoneMsg{Cancelled: true})
		}
		return nil
	}
	m.err = ""
	switch m.step {
	case stepDiscover:
		return m.handleDiscoverKey(msg)
	case stepDefault:
		return m.handleDefaultKey(msg)
	case stepGroups:
		return m.handleGroupsKey(msg)
	case stepGroupEdit:
		return m.handleGroupEditKey(msg)
	case stepReview:
		return m.handleReviewKey(msg)
	}
	return nil
}

func (m *Model) handleDiscoverKey(msg tea.KeyMsg) tea.Cmd {
	switch shortcut(msg) {
	case "esc", "q":
		return doneCmd(DoneMsg{Cancelled: true})
	case "enter", "n":
		m.step = stepDefault
	case "p":
		if m.applyFirstProposal() {
			m.step = stepGroups
		} else {
			m.err = noSuggestedAccessGroups()
		}
	}
	return nil
}

func noSuggestedAccessGroups() string {
	return i18n.Text("Нет предложений access_groups из найденных VPN профилей.",
		"No access groups were suggested by the detected VPN profiles.")
}

func (m *Model) handleDefaultKey(msg tea.KeyMsg) tea.Cmd {
	switch shortcut(msg) {
	case "esc", "q":
		return doneCmd(DoneMsg{Cancelled: true})
	case "b", "backspace":
		m.step = stepDiscover
	case "up", "left", "k", "h":
		m.moveDefault(-1)
	case "down", "right", "tab", "j", "l":
		m.moveDefault(1)
	case "enter", "n":
		m.step = stepGroups
	}
	return nil
}

func (m *Model) handleGroupsKey(msg tea.KeyMsg) tea.Cmd {
	switch shortcut(msg) {
	case "esc", "q":
		return doneCmd(DoneMsg{Cancelled: true})
	case "b", "backspace":
		m.step = stepDefault
	case "up", "k":
		m.moveGroup(-1)
	case "down", "j":
		m.moveGroup(1)
	case "a":
		m.openGroupEditor("", config.AccessGroup{}, "new")
	case "e", "enter":
		if name := m.selectedGroupName(); name != "" {
			m.openGroupEditor(name, m.groups[name], "edit")
		}
	case "p":
		if !m.applyFirstProposal() {
			m.err = noSuggestedAccessGroups()
		}
	case "x", "delete":
		if name := m.selectedGroupName(); name != "" {
			delete(m.groups, name)
			m.refreshGroupNames()
		}
	case "n":
		m.step = stepReview
	}
	return nil
}

func (m *Model) handleGroupEditKey(msg tea.KeyMsg) tea.Cmd {
	s := shortcut(msg)
	switch s {
	case "esc":
		m.step = stepGroups
		return nil
	case "up", "shift+tab", "k":
		m.moveEditField(-1)
		return nil
	case "down", "tab", "j":
		m.moveEditField(1)
		return nil
	case "left", "right":
		if m.editField == fieldTarget {
			m.cycleEditTarget(map[bool]int{true: 1, false: -1}[s == "right"])
		}
		return nil
	case "enter":
		if err := m.commitGroupEdit(); err != nil {
			m.err = err.Error()
			return nil
		}
		m.step = stepGroups
		return nil
	}
	if s == "backspace" {
		m.backspaceEditField()
		return nil
	}
	if text := msg.String(); text != "" && len([]rune(text)) == 1 {
		m.appendEditText(text)
	}
	return nil
}

func (m *Model) handleReviewKey(msg tea.KeyMsg) tea.Cmd {
	switch shortcut(msg) {
	case "esc", "q":
		return doneCmd(DoneMsg{Cancelled: true})
	case "b", "backspace":
		m.step = stepGroups
	case "s":
		return m.save()
	}
	return nil
}

func (m *Model) save() tea.Cmd {
	if m.cfg == nil || m.savePath == "" || m.saveFn == nil {
		m.err = i18n.Text("Не задан путь config.yaml для сохранения.", "Set a path for config.yaml before saving.")
		return nil
	}
	// B64: snapshot the fields we are about to mutate BEFORE touching m.cfg, so
	// that an error from saveFn (disk full / perms) can be rolled back. m.cfg is
	// a pointer shared with orchestrator/UI — leaving partially-mutated state
	// in place causes the next CmdReloadProfile to feed sbgen unsaved edits.
	prevDefault := m.cfg.Routing.Default
	prevGroups := m.cfg.AccessGroups

	m.cfg.Routing.Default = strings.TrimSpace(m.defaultOptions[m.defaultIdx])
	next := copyGroupsFromMap(m.groups)
	for name, g := range next {
		g.Default = false
		next[name] = g
	}
	m.cfg.AccessGroups = next
	backup, err := m.saveFn(m.cfg, m.savePath)
	if err != nil {
		// Rollback in-memory mutation so the live cfg stays in sync with disk.
		m.cfg.Routing.Default = prevDefault
		m.cfg.AccessGroups = prevGroups
		m.err = err.Error()
		return nil
	}
	m.backupPath = backup
	m.savedAt = time.Now()
	return doneCmd(DoneMsg{Saved: true, ReloadRequested: true, BackupPath: backup})
}

func doneCmd(msg DoneMsg) tea.Cmd {
	return func() tea.Msg { return msg }
}

func (m *Model) refreshDefaultOptions() {
	current := ""
	if m.cfg != nil {
		current = strings.TrimSpace(m.cfg.Routing.Default)
	}
	if current == "" {
		current = "direct"
	}
	opts := []string{"direct", "block"}
	for _, c := range m.snapshot.Clients {
		if strings.TrimSpace(c.Name) == "" {
			continue
		}
		opts = append(opts, "via:"+c.Name)
	}
	m.defaultOptions = uniqueStrings(opts)
	m.defaultIdx = 0
	for i, opt := range m.defaultOptions {
		if opt == current || opt == normalizeVia(current) {
			m.defaultIdx = i
			return
		}
	}
	if current != "" {
		m.defaultOptions = append(m.defaultOptions, current)
		m.defaultIdx = len(m.defaultOptions) - 1
	}
}

func (m *Model) refreshGroupNames() {
	m.groupNames = m.groupNames[:0]
	for name := range m.groups {
		m.groupNames = append(m.groupNames, name)
	}
	sort.Strings(m.groupNames)
	if m.groupIdx >= len(m.groupNames) {
		m.groupIdx = len(m.groupNames) - 1
	}
	if m.groupIdx < 0 {
		m.groupIdx = 0
	}
}

func (m *Model) moveDefault(delta int) {
	if len(m.defaultOptions) == 0 {
		return
	}
	m.defaultIdx = (m.defaultIdx + delta + len(m.defaultOptions)) % len(m.defaultOptions)
}

func (m *Model) moveGroup(delta int) {
	if len(m.groupNames) == 0 {
		return
	}
	m.groupIdx = (m.groupIdx + delta + len(m.groupNames)) % len(m.groupNames)
}

func (m *Model) selectedGroupName() string {
	if m.groupIdx < 0 || m.groupIdx >= len(m.groupNames) {
		return ""
	}
	return m.groupNames[m.groupIdx]
}

func (m *Model) applyFirstProposal() bool {
	if len(m.snapshot.Proposals) == 0 {
		return false
	}
	p := m.snapshot.Proposals[0]
	name := strings.TrimSpace(p.Name)
	if name == "" {
		name = "corporate"
	}
	m.groups[name] = copyGroup(p.Group)
	m.refreshGroupNames()
	for i, n := range m.groupNames {
		if n == name {
			m.groupIdx = i
			break
		}
	}
	return true
}

func (m *Model) openGroupEditor(name string, group config.AccessGroup, source string) {
	if name == "" && source == "new" && len(m.snapshot.Proposals) > 0 {
		p := m.snapshot.Proposals[0]
		name, group, source = p.Name, p.Group, "proposal"
	}
	m.edit = groupDraft{
		Name:    name,
		Target:  normalizeTarget(group.Via),
		Domains: strings.Join(group.Domains, ", "),
		CIDRs:   strings.Join(group.IPCidrs, ", "),
		DNS:     strings.Join(group.DNS.Servers, ", "),
	}
	if m.edit.Name == "" {
		m.edit.Name = nextGroupName(m.groups)
	}
	if m.edit.Target == "" {
		m.edit.Target = "direct"
	}
	m.editField = fieldName
	m.editSource = source
	m.step = stepGroupEdit
}

func (m *Model) moveEditField(delta int) {
	n := int(fieldDNS) + 1
	m.editField = groupField((int(m.editField) + delta + n) % n)
}

func (m *Model) cycleEditTarget(delta int) {
	opts := m.defaultOptions
	if len(opts) == 0 {
		opts = []string{"direct", "block"}
	}
	current := normalizeTarget(m.edit.Target)
	idx := 0
	for i, opt := range opts {
		if normalizeTarget(opt) == current {
			idx = i
			break
		}
	}
	m.edit.Target = opts[(idx+delta+len(opts))%len(opts)]
}

func (m *Model) appendEditText(s string) {
	switch m.editField {
	case fieldName:
		m.edit.Name += s
	case fieldDomains:
		m.edit.Domains += s
	case fieldCIDRs:
		m.edit.CIDRs += s
	case fieldDNS:
		m.edit.DNS += s
	}
}

func (m *Model) backspaceEditField() {
	trim := func(s string) string {
		r := []rune(s)
		if len(r) == 0 {
			return s
		}
		return string(r[:len(r)-1])
	}
	switch m.editField {
	case fieldName:
		m.edit.Name = trim(m.edit.Name)
	case fieldDomains:
		m.edit.Domains = trim(m.edit.Domains)
	case fieldCIDRs:
		m.edit.CIDRs = trim(m.edit.CIDRs)
	case fieldDNS:
		m.edit.DNS = trim(m.edit.DNS)
	}
}

func (m *Model) commitGroupEdit() error {
	name := strings.TrimSpace(m.edit.Name)
	if name == "" {
		return errors.New(i18n.Text("Имя access_group обязательно.", "Enter a name for the access group."))
	}
	target := strings.TrimSpace(m.edit.Target)
	if target == "" {
		return errors.New(i18n.Text("Target обязателен.", "Choose a route target."))
	}
	if old := m.selectedGroupName(); old != "" && old != name && m.editSource == "edit" {
		delete(m.groups, old)
	}
	m.groups[name] = config.AccessGroup{
		Via:     target,
		Domains: splitCSV(m.edit.Domains),
		IPCidrs: splitCSV(m.edit.CIDRs),
		DNS:     config.AccessGroupDNS{Servers: splitCSV(m.edit.DNS)},
	}
	m.refreshGroupNames()
	for i, n := range m.groupNames {
		if n == name {
			m.groupIdx = i
			break
		}
	}
	return nil
}

func (m *Model) renderDiscover() string {
	lines := []string{
		titleStyle.Render(" Routing Setup Master "),
		"",
		fmt.Sprintf(i18n.Text("Активный профиль: %s", "Active profile: %s"), fallback(m.snapshot.ActiveProfile, "(none)")),
	}
	if m.snapshot.Scanning {
		lines = append(lines, warnStyle.Render("Discovery refresh is running: adapters, ports, binaries, VPN profile hints."))
	}
	if len(m.snapshot.PreRoutingWarnings) > 0 {
		lines = append(lines, "", warnStyle.Render("Pre-routing readiness"))
		lines = append(lines, warnStyle.Render("  Routing Master is available, but it is safer after clients are ready."))
		for _, w := range m.snapshot.PreRoutingWarnings {
			lines = append(lines, warnStyle.Render("  "+w))
		}
	}
	lines = append(lines, "", accentStyle.Render("Active profile clients"))
	if len(m.snapshot.Clients) == 0 {
		lines = append(lines, dimStyle.Render("  No clients in the active profile."))
	} else {
		for _, c := range m.snapshot.Clients {
			risk := ""
			if c.Risky {
				risk = warnStyle.Render("  risky: down")
			}
			lines = append(lines, fmt.Sprintf("  %-18s %-13s %-12s %s%s", c.Name, c.RunBy+"/"+c.Type, c.State, c.Source, risk))
		}
	}
	lines = append(lines, "", accentStyle.Render("Detected but not configured"))
	if len(m.snapshot.Discovered) == 0 {
		lines = append(lines, dimStyle.Render("  Nothing new detected yet."))
	} else {
		for _, d := range m.snapshot.Discovered {
			lines = append(lines, fmt.Sprintf("  %-18s %-10s %-10s %s", d.Name, d.Type, d.Status, strings.Join(d.Signals, "; ")))
		}
	}
	lines = append(lines, "", accentStyle.Render("Proposed routing groups"))
	if len(m.snapshot.Proposals) == 0 {
		lines = append(lines, dimStyle.Render("  No VPN profile hints with domains/CIDRs/DNS were found."))
	} else {
		for _, p := range m.snapshot.Proposals {
			lines = append(lines, fmt.Sprintf("  %s via %s: %d domains, %d CIDRs, %d DNS", p.Name, p.Group.Via, len(p.Group.Domains), len(p.Group.IPCidrs), len(p.Group.DNS.Servers)))
		}
	}
	lines = appendError(lines, m.err)
	lines = append(lines, "", "[enter] next   [p] apply first proposal   [esc] cancel")
	return frame(m, lines)
}

func (m *Model) renderDefault() string {
	lines := []string{
		titleStyle.Render(" Default Route "),
		"",
		i18n.Text("Выберите маршрут для трафика, который не попал в access_groups или exact routing.rules.",
			"Choose a route for traffic that matches neither an access group nor an explicit routing rule."),
		"",
	}
	for i, opt := range m.defaultOptions {
		mark := "  "
		if i == m.defaultIdx {
			mark = "> "
		}
		warn := ""
		if c, ok := m.clientByTarget(opt); ok && c.Risky {
			warn = warnStyle.Render("  risky: client is down")
		}
		lines = append(lines, fmt.Sprintf("%s%s%s", mark, opt, warn))
	}
	lines = append(lines, "", "[up/down] choose   [enter] next   [b] back   [esc] cancel")
	return frame(m, lines)
}

func (m *Model) renderGroups() string {
	lines := []string{
		titleStyle.Render(" Access Groups "),
		"",
		i18n.Text("Группы описывают домены, CIDR и DNS, которые должны идти через выбранный target.",
			"Access groups specify the domains, CIDRs, and DNS that use a route target."),
		"",
	}
	if len(m.groupNames) == 0 {
		lines = append(lines, dimStyle.Render("  No access_groups yet. Press [a] to add one or [p] to apply a proposal."))
	} else {
		for i, name := range m.groupNames {
			g := m.groups[name]
			mark := "  "
			if i == m.groupIdx {
				mark = "> "
			}
			lines = append(lines, fmt.Sprintf("%s%-18s via %-16s %2d domains  %2d CIDRs  %2d DNS", mark, name, g.Via, len(g.Domains), len(g.IPCidrs), len(g.DNS.Servers)))
		}
	}
	lines = appendError(lines, m.err)
	lines = append(lines, "", "[a] add   [e]/[enter] edit   [p] apply proposal   [x] delete   [n] preview   [b] back")
	return frame(m, lines)
}

func (m *Model) renderGroupEdit() string {
	rows := []struct {
		f     groupField
		label string
		value string
	}{
		{fieldName, "name", m.edit.Name},
		{fieldTarget, "target", m.edit.Target},
		{fieldDomains, "domains csv", m.edit.Domains},
		{fieldCIDRs, "cidrs csv", m.edit.CIDRs},
		{fieldDNS, "dns servers csv", m.edit.DNS},
	}
	lines := []string{
		titleStyle.Render(" Edit Access Group "),
		"",
		"Target cycles between direct, block, and active via:<client> values.",
		"",
	}
	for _, r := range rows {
		mark := "  "
		if r.f == m.editField {
			mark = "> "
		}
		lines = append(lines, fmt.Sprintf("%s%-16s %s", mark, r.label, r.value))
	}
	lines = appendError(lines, m.err)
	lines = append(lines, "", "[tab] next field   [left/right] target   [enter] commit   [esc] cancel")
	return frame(m, lines)
}

func (m *Model) renderReview() string {
	lines := []string{
		titleStyle.Render(" Preview & Save "),
		"",
		fmt.Sprintf("Default route: %s", m.defaultOptions[m.defaultIdx]),
	}
	if len(m.groupNames) == 0 {
		lines = append(lines, "Access groups: none")
	} else {
		lines = append(lines, "Access groups:")
		for _, name := range m.groupNames {
			g := m.groups[name]
			lines = append(lines, fmt.Sprintf("  %s -> %s (%d domains, %d CIDRs, %d DNS)", name, g.Via, len(g.Domains), len(g.IPCidrs), len(g.DNS.Servers)))
		}
	}
	warnings := m.warnings()
	if len(warnings) > 0 {
		lines = append(lines, "", warnStyle.Render("Warnings"))
		for _, w := range warnings {
			lines = append(lines, warnStyle.Render("  "+w))
		}
	}
	lines = append(lines,
		"",
		"Save writes config.yaml backup and asks the running supervisor to reload the active profile.",
	)
	lines = appendError(lines, m.err)
	lines = append(lines, "", "[s] save + reload profile   [b] back   [esc] cancel")
	return frame(m, lines)
}

func (m *Model) renderManual() string {
	lines := []string{
		titleStyle.Render(" Routing Setup Master "),
		"",
		warnStyle.Render("Manual mode is read-only here."),
		"",
		i18n.Text("Маршрутизация сейчас живет в пользовательском sing-box JSON.", "The current routing policy comes from your sing-box JSON."),
		i18n.Text("Routing Setup Master редактирует только auto-mode routing policy в config.yaml.",
			"Routing Master edits the auto-mode routing policy in config.yaml."),
		"",
		i18n.Text("Используйте [w] Advanced Config Wizard, если нужно перейти с manual на auto.",
			"Open Advanced Config Wizard [w] to switch from manual to auto mode."),
		"",
		"[esc] back to dashboard",
	}
	return frame(m, lines)
}

func (m *Model) warnings() []string {
	var out []string
	for _, opt := range append([]string{m.defaultOptions[m.defaultIdx]}, groupTargets(m.groups)...) {
		if c, ok := m.clientByTarget(opt); ok && c.Risky {
			out = append(out, fmt.Sprintf("%s is selectable but currently down", opt))
		}
	}
	return uniqueStrings(out)
}

func (m *Model) clientByTarget(target string) (Client, bool) {
	name := strings.TrimPrefix(normalizeVia(target), "via:")
	for _, c := range m.snapshot.Clients {
		if c.Name == name {
			return c, true
		}
	}
	return Client{}, false
}

func frame(m *Model, lines []string) string {
	w := m.width
	if w <= 0 {
		w = 100
	}
	body := strings.Join(lines, "\n")
	if w >= 98 {
		body = twoColumn(rail(m), body, 24, 3)
	}
	chrome := []string{
		header(m, w),
		progress(m, w),
		"",
		body,
	}
	return lipgloss.NewStyle().Width(w).Padding(1, 2).Render(strings.Join(chrome, "\n"))
}

func header(m *Model, width int) string {
	left := "Routing Setup Master"
	right := fmt.Sprintf("profile %s", fallback(m.snapshot.ActiveProfile, "(none)"))
	space := width - lipgloss.Width(left) - lipgloss.Width(right) - 4
	if space < 1 {
		return accentStyle.Bold(true).Render(left)
	}
	return accentStyle.Bold(true).Render(left) + strings.Repeat(" ", space) + dimStyle.Render(right)
}

func progress(m *Model, width int) string {
	labels := []string{"Discovery", "Default", "Groups", "Preview"}
	cur := map[step]string{
		stepDiscover:  "Discovery",
		stepDefault:   "Default",
		stepGroups:    "Groups",
		stepGroupEdit: "Groups",
		stepReview:    "Preview",
	}[m.step]
	for i, label := range labels {
		if label == cur {
			labels[i] = accentStyle.Render("[" + label + "]")
		}
	}
	line := strings.Join(labels, " > ")
	if width > 0 && lipgloss.Width(line) > width-4 {
		return dimStyle.Render(cur)
	}
	return dimStyle.Render(line)
}

func rail(m *Model) string {
	mode := configMode(m.cfg)
	return strings.Join([]string{
		accentStyle.Bold(true).Render("Scope"),
		"auto routing editor",
		"no client control",
		"",
		"runtime",
		fmt.Sprintf("  clients:    %d", len(m.snapshot.Clients)),
		fmt.Sprintf("  discovered: %d", len(m.snapshot.Discovered)),
		fmt.Sprintf("  proposals:  %d", len(m.snapshot.Proposals)),
		"",
		"draft",
		fmt.Sprintf("  default: %s", safeDefault(m)),
		fmt.Sprintf("  groups:  %d", len(m.groups)),
		"",
		"config",
		fmt.Sprintf("  mode: %s", mode),
	}, "\n")
}

func twoColumn(left, right string, leftWidth, gap int) string {
	leftLines := strings.Split(left, "\n")
	rightLines := strings.Split(right, "\n")
	n := len(leftLines)
	if len(rightLines) > n {
		n = len(rightLines)
	}
	var b strings.Builder
	spacer := strings.Repeat(" ", gap)
	for i := 0; i < n; i++ {
		l, r := "", ""
		if i < len(leftLines) {
			l = leftLines[i]
		}
		if i < len(rightLines) {
			r = rightLines[i]
		}
		if lipgloss.Width(l) > leftWidth {
			l = truncateCells(l, leftWidth)
		}
		b.WriteString(dimStyle.Render(l))
		b.WriteString(strings.Repeat(" ", max(0, leftWidth-lipgloss.Width(l))))
		b.WriteString(spacer)
		b.WriteString(r)
		if i < n-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func truncateCells(s string, width int) string {
	if width <= 0 || lipgloss.Width(s) <= width {
		return s
	}
	r := []rune(s)
	for len(r) > 0 && lipgloss.Width(string(r))+3 > width {
		r = r[:len(r)-1]
	}
	return string(r) + "..."
}

func appendError(lines []string, err string) []string {
	if err == "" {
		return lines
	}
	return append(lines, "", errStyle.Render(err))
}

func configMode(cfg *config.Config) string {
	if cfg == nil || cfg.SingBox.ConfigMode == "" {
		return config.SingBoxConfigModeAuto
	}
	return cfg.SingBox.ConfigMode
}

func copyGroups(cfg *config.Config) map[string]config.AccessGroup {
	if cfg == nil {
		return map[string]config.AccessGroup{}
	}
	return copyGroupsFromMap(cfg.AccessGroups)
}

func copyGroupsFromMap(in map[string]config.AccessGroup) map[string]config.AccessGroup {
	out := make(map[string]config.AccessGroup, len(in))
	for name, g := range in {
		out[name] = copyGroup(g)
	}
	return out
}

func copyGroup(g config.AccessGroup) config.AccessGroup {
	g.Domains = append([]string(nil), g.Domains...)
	g.IPCidrs = append([]string(nil), g.IPCidrs...)
	g.DNS.Servers = append([]string(nil), g.DNS.Servers...)
	return g
}

func splitCSV(s string) []string {
	var out []string
	seen := map[string]bool{}
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		key := strings.ToLower(part)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, part)
	}
	return out
}

func uniqueStrings(in []string) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func groupTargets(groups map[string]config.AccessGroup) []string {
	out := make([]string, 0, len(groups))
	for _, g := range groups {
		out = append(out, g.Via)
	}
	return out
}

func normalizeVia(v string) string {
	v = strings.TrimSpace(v)
	switch v {
	case "", "direct", "block":
		return v
	}
	if strings.HasPrefix(v, "via:") {
		return v
	}
	return "via:" + v
}

func normalizeTarget(v string) string {
	return normalizeVia(v)
}

func nextGroupName(groups map[string]config.AccessGroup) string {
	if _, ok := groups["corporate"]; !ok {
		return "corporate"
	}
	for i := 2; ; i++ {
		name := fmt.Sprintf("group%d", i)
		if _, ok := groups[name]; !ok {
			return name
		}
	}
}

func safeDefault(m *Model) string {
	if m == nil || len(m.defaultOptions) == 0 || m.defaultIdx < 0 || m.defaultIdx >= len(m.defaultOptions) {
		return "-"
	}
	return m.defaultOptions[m.defaultIdx]
}

func fallback(v, fb string) string {
	if strings.TrimSpace(v) == "" {
		return fb
	}
	return v
}

func shortcut(msg tea.KeyMsg) string {
	return keyinput.NormalizeShortcut(msg.String())
}

var (
	titleStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#33CC66")).Bold(true)
	warnStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFCC33"))
	errStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF5555")).Bold(true)
	dimStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#7F7F7F"))
	accentStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#66D9EF"))
)
