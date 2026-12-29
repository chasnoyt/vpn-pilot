package ui

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"singbox-watchdog/internal/configset"
	"singbox-watchdog/internal/i18n"
)

// Startup config menu.
//
// Routing rules are global rather than per-profile, so "travel mode" is a whole
// config file. The menu therefore selects a file — and because a file name is a
// poor label for a mode, every config is addressed by an alias from
// internal/configset; the rows show aliases, and the path is shown only as the
// detail line of the focused row.
//
// The screen runs BEFORE the supervisor touches anything: sing-box is not
// started, no guard has acquired an adapter, the doctor has not run. The
// selection travels back as events.CmdSelectStartupConfig and the supervisor
// loads that file. See cmd/watchdog/run.go.

// ConfigChoice is one row of the startup menu.
type ConfigChoice struct {
	Alias   string
	Path    string
	Note    string
	Missing bool // registered but the file is gone
}

// StartupPicker carries everything the menu needs: the rows, which one is the
// default, how long to wait before taking that default unattended, and the two
// hooks that let a typed-in file join the registry.
//
// Validate checks a typed name and its body, returning the absolute path plus
// non-fatal warnings. Save registers alias -> path. Both are injected so the
// screen stays testable without touching disk.
type StartupPicker struct {
	Profiles func(path string) ([]string, error) // default profile first
	Choices  []ConfigChoice
	Default  string
	Timeout  time.Duration
	BaseDir  string
	Validate func(raw string) (path string, warnings []string, err error)
	Save     func(alias, path string) error
}

type configPickerDoneMsg struct {
	Path    string
	Profile string
	Quit    bool
}

type configPickerMode int

const (
	pickerModeList configPickerMode = iota
	pickerModeAlias
	pickerModeProfile
)

type configPickerModel struct {
	loadProfiles func(string) ([]string, error)
	profiles     []string
	profileFocus int
	choices      []ConfigChoice
	focus        int
	mode         configPickerMode
	input        textinput.Model
	status       string
	statusKind   int    // 0 dim, 1 ok, 2 warn, 3 error
	pending      string // validated path waiting for an alias
	deadline     time.Time
	timeout      time.Duration
	baseDir      string
	validate     func(string) (string, []string, error)
	save         func(alias, path string) error
}

func newConfigPickerModel(p StartupPicker, now time.Time) *configPickerModel {
	ti := textinput.New()
	ti.Prompt = "file> "
	ti.Placeholder = configPathPlaceholder()
	ti.CharLimit = 300
	ti.SetWidth(60)
	ti.Focus()

	m := &configPickerModel{
		loadProfiles: p.Profiles,
		choices:      p.Choices,
		input:        ti,
		timeout:      p.Timeout,
		baseDir:      p.BaseDir,
		validate:     p.Validate,
		save:         p.Save,
	}
	for i, c := range p.Choices {
		if c.Path != "" && p.Default != "" && configset.SamePath(c.Path, p.Default) {
			m.focus = i
			break
		}
	}
	if p.Timeout > 0 {
		m.deadline = now.Add(p.Timeout)
	}
	return m
}

func (m *configPickerModel) Init() tea.Cmd { return nil }

// tick drives the unattended countdown. It returns a done message once the
// deadline passes so a machine that reboots with nobody at the keyboard still
// comes up on the default config.
func (m *configPickerModel) tick(now time.Time) tea.Cmd {
	if m.deadline.IsZero() || now.Before(m.deadline) {
		return nil
	}
	m.deadline = time.Time{}
	path := m.defaultPath()
	if path == "" {
		return nil
	}
	return func() tea.Msg { return configPickerDoneMsg{Path: path} }
}

func (m *configPickerModel) defaultPath() string {
	if m.focus >= 0 && m.focus < len(m.choices) {
		return m.choices[m.focus].Path
	}
	return ""
}

// secondsLeft is what the countdown line shows; 0 means "no countdown".
func (m *configPickerModel) secondsLeft(now time.Time) int {
	if m.deadline.IsZero() {
		return 0
	}
	d := m.deadline.Sub(now)
	if d < 0 {
		return 0
	}
	return int(d.Seconds()) + 1
}

func (m *configPickerModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	key, ok := msg.(tea.KeyMsg)
	if !ok {
		return m, nil
	}
	// Somebody is at the keyboard: never yank the screen from under them.
	m.deadline = time.Time{}

	sc := shortcut(key)
	if sc == "ctrl+c" {
		return m, func() tea.Msg { return configPickerDoneMsg{Quit: true} }
	}
	if m.mode == pickerModeAlias {
		return m.updateAlias(key, sc)
	}
	if m.mode == pickerModeProfile {
		return m.updateProfile(sc)
	}
	return m.updateList(key, sc)
}

func (m *configPickerModel) updateList(key tea.KeyMsg, sc string) (tea.Model, tea.Cmd) {
	typed := strings.TrimSpace(m.input.Value())

	switch sc {
	case "up", "shift+tab":
		if n := len(m.choices); n > 0 {
			m.focus = (m.focus - 1 + n) % n
		}
		return m, nil
	case "down", "tab":
		if n := len(m.choices); n > 0 {
			m.focus = (m.focus + 1) % n
		}
		return m, nil
	case "esc":
		if typed != "" {
			m.input.SetValue("")
			m.setStatus("", 0)
			return m, nil
		}
		return m, nil
	case "enter":
		if typed == "" {
			return m.selectIndex(m.focus)
		}
		return m.submitPath(typed)
	}

	// Digits are row hotkeys only while nothing is typed, so a file name that
	// starts with a digit still reaches the input (same rule as the trace-URL
	// presets in the Routing tab).
	if typed == "" && len(sc) == 1 && sc[0] >= '1' && sc[0] <= '9' {
		return m.selectIndex(int(sc[0] - '1'))
	}

	var cmd tea.Cmd
	m.input, cmd = m.input.Update(key)
	return m, cmd
}

func (m *configPickerModel) updateAlias(key tea.KeyMsg, sc string) (tea.Model, tea.Cmd) {
	switch sc {
	case "esc":
		m.mode = pickerModeList
		m.pending = ""
		m.input.Prompt = "file> "
		m.input.Placeholder = configPathPlaceholder()
		m.input.SetValue("")
		m.setStatus(i18n.Text("отменено: конфиг не добавлен", "Config registration canceled."), 0)
		return m, nil
	case "enter":
		alias := strings.TrimSpace(m.input.Value())
		if alias == "" {
			alias = m.input.Placeholder
		}
		path := m.pending
		if m.save != nil {
			if err := m.save(alias, path); err != nil {
				m.setStatus(i18n.Text("алиас: ", "Alias: ")+err.Error(), 3)
				return m, nil
			}
		}
		m.choices = append(m.choices, ConfigChoice{Alias: alias, Path: path})
		m.focus = len(m.choices) - 1
		m.mode = pickerModeList
		m.input.SetValue("")
		m.input.Prompt = "file> "
		m.input.Placeholder = configPathPlaceholder()
		return m.chooseConfig(path)
	}
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(key)
	return m, cmd
}

func (m *configPickerModel) selectIndex(i int) (tea.Model, tea.Cmd) {
	if i < 0 || i >= len(m.choices) {
		return m, nil
	}
	c := m.choices[i]
	m.focus = i
	if c.Missing {
		m.setStatus(i18n.Text("файла нет на диске: ", "File not found: ")+c.Path, 3)
		return m, nil
	}
	return m.chooseConfig(c.Path)
}

func (m *configPickerModel) chooseConfig(path string) (tea.Model, tea.Cmd) {
	var profiles []string
	if m.loadProfiles != nil {
		var err error
		profiles, err = m.loadProfiles(path)
		if err != nil {
			m.setStatus(firstLine(err.Error()), 3)
			return m, nil
		}
	}
	if len(profiles) > 1 {
		m.mode = pickerModeProfile
		m.pending = path
		m.profiles = profiles
		m.profileFocus = 0
		m.setStatus("", 0)
		return m, nil
	}
	profile := ""
	if len(profiles) == 1 {
		profile = profiles[0]
	}
	return m, func() tea.Msg { return configPickerDoneMsg{Path: path, Profile: profile} }
}

func (m *configPickerModel) updateProfile(sc string) (tea.Model, tea.Cmd) {
	n := len(m.profiles)
	switch sc {
	case "esc":
		m.mode = pickerModeList
		m.pending = ""
		return m, nil
	case "up", "shift+tab":
		m.profileFocus = (m.profileFocus + n - 1) % n
		return m, nil
	case "down", "tab":
		m.profileFocus = (m.profileFocus + 1) % n
		return m, nil
	case "enter":
	default:
		if len(sc) != 1 || sc[0] < '1' || sc[0] > '9' || int(sc[0]-'1') >= n {
			return m, nil
		}
		m.profileFocus = int(sc[0] - '1')
	}
	pick := configPickerDoneMsg{Path: m.pending, Profile: m.profiles[m.profileFocus]}
	return m, func() tea.Msg { return pick }
}

// submitPath runs the two-stage validation the user asked for: the NAME
// (a .yaml/.yml file that exists) and then the BODY (it must load through the
// real config loader). Only after both pass is an alias requested.
func (m *configPickerModel) submitPath(raw string) (tea.Model, tea.Cmd) {
	if m.validate == nil {
		m.setStatus(i18n.Text("проверка конфигов недоступна в этой сборке", "Config validation is unavailable in this build."), 3)
		return m, nil
	}
	path, warnings, err := m.validate(raw)
	if err != nil {
		m.setStatus(strings.TrimSpace(firstLine(err.Error())), 3)
		return m, nil
	}
	// Already registered: nothing to name, just start with it.
	for i, c := range m.choices {
		if configset.SamePath(c.Path, path) {
			m.focus = i
			m.input.SetValue("")
			return m.chooseConfig(path)
		}
	}

	m.pending = path
	m.mode = pickerModeAlias
	m.input.Prompt = "alias> "
	m.input.Placeholder = configset.DefaultAlias(path)
	m.input.SetValue("")
	msg := fmt.Sprintf(i18n.Text("конфиг валиден: %s — задайте алиас (Enter = «%s»)", "%s is valid. Enter an alias or press Enter to use %q."), filepath.Base(path), m.input.Placeholder)
	kind := 1
	if len(warnings) > 0 {
		msg += fmt.Sprintf(i18n.Text("; предупреждений: %d — %s", " Warnings (%d): %s"), len(warnings), strings.TrimSpace(firstLine(warnings[0])))
		kind = 2
	}
	m.setStatus(msg, kind)
	return m, nil
}

func (m *configPickerModel) setStatus(text string, kind int) {
	m.status = text
	m.statusKind = kind
}

func (m *configPickerModel) View() tea.View { return tea.NewView("") }

func (m *configPickerModel) renderString(width, height int, alerts []StartupAlert, now time.Time) string {
	if width <= 0 {
		width = defaultWidth
	}
	if height <= 0 {
		height = defaultHeight
	}
	cardW := minInt(96, maxInt(50, width-10))
	if m.mode == pickerModeProfile {
		lines := []string{
			statusTitleStyle.Render("Choose the VPN clients for this run"),
			dimStyle.Render("Routing config " + filepath.Base(m.pending)),
			"",
		}
		rows := maxInt(1, height-10)
		start := maxInt(0, m.profileFocus-rows+1)
		for i := start; i < minInt(len(m.profiles), start+rows); i++ {
			label := fmt.Sprintf("%d) %s", i+1, m.profiles[i])
			if i == 0 {
				label += "  (default)"
			}
			label = truncateTail(label, cardW-5)
			if i == m.profileFocus {
				label = popupSelectedStyle.Render("> " + label)
			} else {
				label = "  " + label
			}
			lines = append(lines, label)
		}
		lines = append(lines, "", dimStyle.Render("[↑↓] navigate   [enter] start   [1..9] select   [esc] back"))
		return fitFrameToWindow(centerBlock(boxed(" Client profile ", strings.Join(lines, "\n"), borderOK, cardW), width, height), width, height)
	}

	lines := []string{
		statusTitleStyle.Render("Choose the routing and DNS policy"),
		dimStyle.Render("If it has multiple client profiles, choose one next."),
		"",
		m.renderChoices(cardW),
		"",
		m.renderDetail(cardW),
		"",
		m.input.View(),
	}
	if m.status != "" {
		lines = append(lines, m.renderStatus(cardW))
	}
	lines = append(lines, "", m.renderLegend(now))
	if len(alerts) > 0 {
		lines = append(lines, "", firstStartAlertLine(alerts[0], cardW))
	}
	card := boxed(" Routing config ", strings.Join(lines, "\n"), borderOK, cardW)
	return fitFrameToWindow(centerBlock(card, width, height), width, height)
}

func (m *configPickerModel) renderChoices(width int) string {
	if len(m.choices) == 0 {
		return lvlWarnStyle.Render(i18n.Text("Ни одного конфига не зарегистрировано — введите путь ниже.", "No configs registered. Enter a file path below."))
	}
	aliasW := 0
	for _, c := range m.choices {
		if n := len([]rune(c.Alias)); n > aliasW {
			aliasW = n
		}
	}
	aliasW = minInt(maxInt(aliasW, 8), 24)

	var lines []string
	for i, c := range m.choices {
		cursor := " "
		if i == m.focus && m.mode == pickerModeList {
			cursor = ">"
		}
		hotkey := "  "
		if i < 9 {
			hotkey = fmt.Sprintf("%d)", i+1)
		}
		alias := padRight(c.Alias, aliasW)
		note := c.Note
		if c.Missing {
			note = i18n.Text("файл отсутствует", "File missing")
			if c.Note != "" {
				note += " — " + c.Note
			}
		}
		line := cursor + " " + hotkey + " " + alias + "  " + truncateTail(note, maxInt(10, width-aliasW-14))
		switch {
		case c.Missing:
			line = lvlErrStyle.Render(line)
		case i == m.focus && m.mode == pickerModeList:
			line = popupSelectedStyle.Render(line)
		}
		lines = append(lines, line)
	}
	return strings.Join(lines, "\n")
}

func (m *configPickerModel) renderDetail(width int) string {
	if m.mode == pickerModeAlias {
		return dimStyle.Render(i18n.Text("новый конфиг: ", "New config: ") + truncateTail(m.pending, maxInt(20, width-16)))
	}
	if m.focus < 0 || m.focus >= len(m.choices) {
		return dimStyle.Render(" ")
	}
	return dimStyle.Render(i18n.Text("файл: ", "File: ") + truncateTail(m.choices[m.focus].Path, maxInt(20, width-8)))
}

func (m *configPickerModel) renderStatus(width int) string {
	text := truncateTail(m.status, maxInt(20, width-4))
	switch m.statusKind {
	case 1:
		return stStyleOK.Render(text)
	case 2:
		return lvlWarnStyle.Render(text)
	case 3:
		return lvlErrStyle.Render(text)
	}
	return dimStyle.Render(text)
}

func (m *configPickerModel) renderLegend(now time.Time) string {
	if m.mode == pickerModeAlias {
		return lipgloss.NewStyle().Bold(true).Foreground(colOK).Render(i18n.Text("[enter] сохранить алиас", "[enter] save alias")) +
			dimStyle.Render(i18n.Text("   [esc] назад   [ctrl+c] выход", "   [esc] back   [ctrl+c] quit"))
	}
	legend := lipgloss.NewStyle().Bold(true).Foreground(colOK).Render(i18n.Text("[enter] выбрать конфиг", "[enter] select config")) +
		dimStyle.Render(i18n.Text("   [1..9] выбор   [↑↓] листать   имя файла — добавить свой   [ctrl+c] выход",
			"   [1..9] select   [↑↓] move   type path to add   [ctrl+c] quit"))
	if s := m.secondsLeft(now); s > 0 {
		alias := ""
		if m.focus >= 0 && m.focus < len(m.choices) {
			alias = m.choices[m.focus].Alias
		}
		legend += "\n" + lvlWarnStyle.Render(fmt.Sprintf(i18n.Text("без нажатий стартую «%s» через %d с", "Starting %q in %ds"), alias, s))
	}
	return legend
}

func configPathPlaceholder() string {
	return i18n.Text("config.office.yaml — путь или имя файла", "config.office.yaml — path or filename")
}
