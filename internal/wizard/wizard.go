// Package wizard is the in-TUI config editor. The main TUI embeds a *Model as
// an optional field; when non-nil its Update/View take over the screen until
// the user finishes or cancels. Exit is signalled via DoneMsg (not tea.Quit),
// so the host model can fold the result back into the dashboard.
//
// The wizard is intentionally a policy editor, not a process orchestrator:
// it writes config.yaml and lets the supervisor apply it on restart.
package wizard

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/i18n"
)

// DoneMsg is emitted when the wizard exits. The host model switches on the
// fields to decide whether to log, shutdown, or just restore the dashboard.
type DoneMsg struct {
	Saved            bool
	RestartRequested bool
}

// Model is a bubbletea sub-model. Pointer receiver so step handlers can mutate
// the model in place (current step index, saved state).
type Model struct {
	width, height int

	cfg      *config.Config
	savePath string

	// Discovery seam. Defaults to LiveSystem() in New; tests override by
	// assigning a stub directly (tests are in-package). Individual step code
	// nil-guards each field so a zero-value System never panics.
	sys    System
	sbInfo discover.SingBoxInfo // captured by singboxStep after the user commits a config path

	steps   []step
	current int

	// Populated after a successful save. Rendered by the post-save step.
	backupPath string
	savedAt    time.Time
	err        error

	// first-run RunBy: wizard was opened because config.yaml did not exist.
	// Changes welcome/postSave rendering and enables post-save auto-advance.
	firstRun   bool
	discovered skeletonResult
}

// New builds a wizard snapshot around cfg. savePath is where Render() output
// is written on Save; a backup is placed alongside when that path exists.
// Discovery is wired to LiveSystem — tests override m.sys after construction.
func New(cfg *config.Config, savePath string) *Model {
	m := &Model{
		cfg:      cfg,
		savePath: savePath,
		sys:      LiveSystem(),
	}
	m.steps = []step{
		&welcomeStep{},
		&singboxStep{},
		&clientsStep{},
		&presetFormStep{},
		&customClientStep{},
		&profilesStep{},
		&defaultProfileStep{},
		&routingStep{},
		&supervisorStep{},
		&reviewStep{},
		&postSaveStep{},
	}
	return m
}

// NewFirstRun builds a wizard for a machine that has no config.yaml yet.
// It populates a minimal default config, runs discovery, applies the skeleton,
// and marks the model as first-run so welcome/postSave render appropriately.
// path is where the wizard will write the new config.yaml.
func NewFirstRun(path string) *Model {
	cfg := &config.Config{
		Supervisor: config.Supervisor{
			ShutdownTimeout: 15 * time.Second,
			MaxRestarts:     10,
			RestartWindow:   5 * time.Minute,
		},
		Logging: config.Logging{
			File:       "./watchdog.log",
			MaxSizeMB:  1,
			MaxBackups: 0,
		},
		SingBox: config.SingBox{
			ConfigMode:    config.SingBoxConfigModeAuto,
			EffectivePath: config.DefaultEffectivePath,
			TUNInterface:  config.DefaultTUNInterface,
			Cleanup:       config.CleanupAuto,
		},
	}
	m := &Model{
		cfg:      cfg,
		savePath: path,
		sys:      LiveSystem(),
		firstRun: true,
	}
	m.steps = []step{
		&welcomeStep{},
		&singboxStep{},
		&clientsStep{},
		&presetFormStep{},
		&customClientStep{},
		&profilesStep{},
		&defaultProfileStep{},
		&routingStep{},
		&supervisorStep{},
		&reviewStep{},
		&postSaveStep{},
	}
	m.discovered = buildSkeleton(m.sys)
	m.discovered.Apply(m.cfg)
	return m
}

// openCustomForm seeds the customClient step and switches to it. editName ""
// opens in add mode; non-empty puts the form in edit mode for that client key.
// Called by clientsStep when [c] is pressed in the picker or [e] is pressed on
// a client that Match cannot identify.
func (m *Model) openCustomForm(editName string) {
	idx := m.stepIndex("customClient")
	if idx < 0 {
		return
	}
	cf, ok := m.steps[idx].(*customClientStep)
	if !ok {
		return
	}
	cf.reset()
	cf.originalName = editName
	m.current = idx
}

// openPresetForm seeds the presetForm step and switches to it. editName ""
// opens in add mode; non-empty puts the form in edit mode for that client
// key. Called by clientsStep when the picker commits or [e] is pressed.
func (m *Model) openPresetForm(p *Preset, editName string) {
	idx := m.stepIndex("presetForm")
	if idx < 0 || p == nil {
		return
	}
	pf, ok := m.steps[idx].(*presetFormStep)
	if !ok {
		return
	}
	pf.reset()
	pf.preset = p
	pf.originalName = editName
	m.current = idx
}

func (m *Model) Init() tea.Cmd { return nil }

func (m *Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch t := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = t.Width, t.Height
		return m, nil
	}
	if m.current < 0 || m.current >= len(m.steps) {
		return m, nil
	}
	cmd := m.steps[m.current].Update(m, msg)
	return m, cmd
}

func (m *Model) View() tea.View {
	v := tea.NewView(m.RenderString())
	v.AltScreen = true
	return v
}

// RenderString returns the plain rendered string for the current step. Used by
// both View() (wrapped in tea.View) and by the dashboard composer when the
// wizard is embedded in the main model.
func (m *Model) RenderString() string {
	if m.current < 0 || m.current >= len(m.steps) {
		return ""
	}
	return m.steps[m.current].View(m)
}

// stepIndex returns the index of the step with the given name, or -1 if the
// wizard has no step by that name (shouldn't happen in practice — scaffolding
// wires a fixed list).
func (m *Model) stepIndex(name string) int {
	for i, s := range m.steps {
		if s.Name() == name {
			return i
		}
	}
	return -1
}

// ---- step contract ----

type step interface {
	Name() string
	View(m *Model) string
	Update(m *Model, msg tea.Msg) tea.Cmd
}

// cancelCmd emits DoneMsg{} (neither saved nor restart). Used by every step
// that binds Esc as cancel.
func cancelCmd() tea.Msg { return DoneMsg{} }

// ---- welcome ----

type welcomeStep struct{}

func (welcomeStep) Name() string { return "welcome" }

func (welcomeStep) View(m *Model) string {
	if m.firstRun {
		return welcomeFirstRunView(m)
	}
	title := titleStyle.Render(" Advanced Config Wizard ")
	lines := []string{
		title,
		"",
		i18n.Text("Мастер тонкой настройки профиля: sing-box mode, клиенты, профили, exact",
			"Configure the sing-box mode, clients, profiles, routing rules,"),
		i18n.Text("routing, supervisor и финальный review перед записью config.yaml.",
			"and supervisor. Review your changes before saving config.yaml."),
		"",
		i18n.Text("Текущий routing session продолжает работать в фоне. Изменения применяются",
			"The current routing session keeps running in the background. To apply changes,"),
		i18n.Text("после restart supervisor на финальном экране или вручную позже.",
			"restart the supervisor from the final screen or restart it manually later."),
		"",
		fmt.Sprintf("Target file:  %s", m.savePath),
		i18n.Text("Перед сохранением рядом создается backup: <this file>.bak.<timestamp>.",
			"Before saving, the wizard backs up the file as <file>.bak.<timestamp>."),
		"",
		"[enter]   continue",
		"[esc]     back to dashboard",
	}
	return frame(m, lines)
}

func welcomeFirstRunView(m *Model) string {
	lines := []string{
		titleStyle.Render(" First Launch Init "),
		"",
		i18n.Text("config.yaml не найден. Мастер создаст базовый auto-mode policy file.",
			"config.yaml is missing. The wizard will create a basic policy file in auto mode."),
		fmt.Sprintf("Target file:  %s", m.savePath),
		"",
		i18n.Text("sing-box будет владельцем TUN/DNS/routes. VPN clients добавляются как underlay:",
			"sing-box manages TUN, DNS, and routes. To use a VPN client as an underlay,"),
		i18n.Text("tunnel по adapter name, proxy по local port.", "specify the adapter name for a tunnel or the local port for a proxy."),
		"",
		i18n.Text("Перед продолжением запустите нужные VPN clients и нажмите [r],",
			"Start the VPN clients you want to use, then press [r]"),
		i18n.Text("чтобы обновить adapters, ports и installed binaries.", "to scan for adapters, ports, and installed executables."),
		"",
	}

	if len(m.discovered.Clients) > 0 || m.discovered.SingBoxPath != "" {
		lines = append(lines, i18n.Text("Найдено автоматически:", "Detected automatically:"))
		if m.discovered.SingBoxPath != "" {
			lines = append(lines, fmt.Sprintf("  ✓ sing-box        %s", m.discovered.SingBoxPath))
		}
		for _, c := range m.discovered.Clients {
			p := Find(c.PresetID)
			display := c.PresetID
			if p != nil {
				display = p.Display
			}
			detail := c.Adapter
			if detail == "" && c.Path != "" {
				detail = c.Path
			}
			if detail != "" {
				lines = append(lines, fmt.Sprintf("  ✓ %-16s %s", display, detail))
			} else {
				lines = append(lines, fmt.Sprintf("  ✓ %s", display))
			}
		}
	} else {
		lines = append(lines, dimStyle.Render(i18n.Text("VPN clients пока не найдены — запустите их и нажмите [r] для повторного поиска.",
			"No VPN clients detected. Start them and press [r] to scan again.")))
	}

	lines = append(lines,
		"",
		"[enter]   continue",
		"[r]       re-detect VPN clients",
		"[esc]     quit without creating config",
	)
	return frame(m, lines)
}

func (welcomeStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return nil
	}
	switch shortcut(k) {
	case "enter":
		if idx := m.stepIndex("singbox"); idx >= 0 {
			m.current = idx
		}
	case "r":
		if m.firstRun {
			// Re-run discovery: clear skeleton-contributed clients/profiles, re-apply.
			m.cfg.Clients = nil
			m.cfg.Profiles = nil
			m.cfg.DefaultProfile = ""
			m.discovered = buildSkeleton(m.sys)
			m.discovered.Apply(m.cfg)
		}
	case "esc":
		return cancelCmd
	}
	return nil
}

// ---- post-save ----

type postSaveStep struct{}

func (postSaveStep) Name() string { return "postSave" }

func (postSaveStep) View(m *Model) string {
	if m.firstRun {
		lines := []string{
			titleStyle.Render(" Done "),
			"",
			fmt.Sprintf("config.yaml created at:  %s", m.savePath),
			"",
			"Starting supervisor...",
		}
		return frame(m, lines)
	}
	lines := []string{
		titleStyle.Render(" Saved "),
		"",
		fmt.Sprintf("Config saved to:  %s", m.savePath),
	}
	if m.backupPath != "" {
		lines = append(lines, fmt.Sprintf("Backup:           %s", m.backupPath))
	} else {
		lines = append(lines, dimStyle.Render("No previous config existed; no backup written."))
	}
	lines = append(lines,
		"",
		warnStyle.Render("Running supervisor still uses the OLD config until restarted."),
		"",
		"[r]       restart supervisor now (applies the new config)",
		"[esc]     keep current run; restart later manually",
	)
	return frame(m, lines)
}

func (postSaveStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	if m.firstRun {
		// Auto-advance is driven by the tick cmd returned from reviewStep.Update;
		// postSaveStep itself just renders and waits for DoneMsg from the shell.
		return nil
	}
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return nil
	}
	switch shortcut(k) {
	case "r":
		return func() tea.Msg { return DoneMsg{Saved: true, RestartRequested: true} }
	case "esc":
		return func() tea.Msg { return DoneMsg{Saved: true, RestartRequested: false} }
	}
	return nil
}

// ---- rendering helpers ----

// frame renders the shared wizard chrome and pads to the terminal size. The
// wizard owns the full screen while active, so the chrome carries orientation:
// routing concept, step progress, and a compact config snapshot.
func frame(m *Model, lines []string) string {
	w := m.width
	if w <= 0 {
		w = 80
	}
	body := strings.Join(lines, "\n")
	rendered := body
	if w >= 92 {
		rendered = twoColumn(renderWizardRail(m), body, 25, 3)
	}
	chrome := []string{
		renderWizardHeader(m, w),
		renderWizardProgress(m, w),
		"",
		rendered,
	}
	return lipgloss.NewStyle().
		Width(w).
		Padding(1, 2).
		Render(strings.Join(chrome, "\n"))
}

var (
	titleStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#33CC66")).Bold(true)
	warnStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFCC33"))
	errStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#FF5555")).Bold(true)
	dimStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#7F7F7F"))
	accentStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#66D9EF"))
)

type wizardStage struct {
	name  string
	label string
}

var wizardStages = []wizardStage{
	{"welcome", "Start"},
	{"singbox", "sing-box"},
	{"clients", "Underlays"},
	{"profiles", "Profiles"},
	{"defaultProfile", "Default"},
	{"routing", "Routing"},
	{"supervisor", "Supervisor"},
	{"review", "Review"},
	{"postSave", "Saved"},
}

func renderWizardHeader(m *Model, width int) string {
	stepNo, total, label := wizardStageInfo(m)
	left := fmt.Sprintf("Advanced Config Wizard  %d/%d  %s", stepNo, total, label)
	right := routingOwnerSummary(m)
	line := left
	if width > 0 {
		space := width - lipgloss.Width(left) - lipgloss.Width(right) - 4
		if space > 1 {
			line = left + strings.Repeat(" ", space) + dimStyle.Render(right)
		}
	}
	return accentStyle.Bold(true).Render(line)
}

func renderWizardProgress(m *Model, width int) string {
	_, _, cur := wizardStageInfo(m)
	labels := make([]string, 0, len(wizardStages))
	for _, st := range wizardStages {
		part := st.label
		if st.label == cur {
			part = accentStyle.Render("[" + st.label + "]")
		}
		labels = append(labels, part)
	}
	line := strings.Join(labels, " > ")
	if width > 0 && lipgloss.Width(line) > width-4 {
		return progressBar(m, width-4)
	}
	return dimStyle.Render(line)
}

func progressBar(m *Model, width int) string {
	if width < 12 {
		width = 12
	}
	stepNo, total, _ := wizardStageInfo(m)
	fill := width * stepNo / total
	if fill < 1 {
		fill = 1
	}
	if fill > width {
		fill = width
	}
	return accentStyle.Render(strings.Repeat("#", fill)) + dimStyle.Render(strings.Repeat("-", width-fill))
}

func renderWizardRail(m *Model) string {
	mode := inferredMode(m.cfg)
	if mode == "" {
		mode = config.SingBoxConfigModeAuto
	}
	active := m.cfg.DefaultProfile
	if active == "" {
		active = "(none)"
	}
	tunnels, proxies := clientTypeCounts(m.cfg)
	runUser, runMaster, runCLI := clientRunByCounts(m.cfg)
	return strings.Join([]string{
		accentStyle.Bold(true).Render("Config scope"),
		"sing-box owns",
		"  TUN / DNS / routes",
		"",
		"Clients are underlays",
		fmt.Sprintf("  tunnel: %d", tunnels),
		fmt.Sprintf("  proxy:  %d", proxies),
		"",
		"run_by",
		fmt.Sprintf("  user:   %d", runUser),
		fmt.Sprintf("  master: %d", runMaster),
		fmt.Sprintf("  cli:    %d", runCLI),
		"",
		"config",
		fmt.Sprintf("  mode:   %s", mode),
		fmt.Sprintf("  profile:%s", active),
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
		pad := leftWidth - lipgloss.Width(l)
		if pad < 0 {
			pad = 0
		}
		b.WriteString(dimStyle.Render(l))
		b.WriteString(strings.Repeat(" ", pad))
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
	runes := []rune(s)
	for len(runes) > 0 && lipgloss.Width(string(runes))+1 > width {
		runes = runes[:len(runes)-1]
	}
	return string(runes) + "…"
}

func wizardStageInfo(m *Model) (int, int, string) {
	currentName := ""
	if m.current >= 0 && m.current < len(m.steps) {
		currentName = m.steps[m.current].Name()
	}
	switch currentName {
	case "presetForm", "customClient":
		currentName = "clients"
	}
	for i, st := range wizardStages {
		if st.name == currentName {
			return i + 1, len(wizardStages), st.label
		}
	}
	return 1, len(wizardStages), "Concept"
}

func routingOwnerSummary(m *Model) string {
	mode := inferredMode(m.cfg)
	if mode == config.SingBoxConfigModeManual {
		return "manual JSON; advanced metadata editor"
	}
	return "auto policy -> sing-box.effective.json"
}

func clientTypeCounts(cfg *config.Config) (tunnels, proxies int) {
	for _, spec := range cfg.Clients {
		switch spec.Type {
		case config.TypeTunnel:
			tunnels++
		case config.TypeProxy:
			proxies++
		}
	}
	return tunnels, proxies
}

func clientRunByCounts(cfg *config.Config) (user, master, cli int) {
	for _, spec := range cfg.Clients {
		switch spec.RunBy {
		case config.RunByUser:
			user++
		case config.RunByMaster:
			master++
		case config.RunByCLI:
			cli++
		}
	}
	return user, master, cli
}
