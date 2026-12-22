package wizard

import (
	"fmt"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

// textField wraps bubbles/textinput.Model with a display label.
// All cursor movement (←/→/Home/End), word-delete (Ctrl+W/Ctrl+U),
// and selection are handled by the embedded Model without extra code.
type textField struct {
	label string
	input textinput.Model
}

// newTextField creates a pre-filled text field. The caller must call
// input.Focus() on whichever field is initially active.
func newTextField(label, value string) textField {
	ti := textinput.New()
	ti.SetValue(value)
	ti.Prompt = ""  // no leading "> " glyph
	ti.SetWidth(60) // sliding window for long paths
	return textField{label: label, input: ti}
}

// update forwards any tea.Msg to the embedded textinput and returns its cmd
// (cursor-blink tick, if the field is focused).
func (f *textField) update(msg tea.Msg) tea.Cmd {
	var cmd tea.Cmd
	f.input, cmd = f.input.Update(msg)
	return cmd
}

// render returns "→ label  value▌" (focused) or "  label  value" (unfocused).
// Focus/Blur must be set on f.input by the step before render is called.
func (f textField) render(focused bool) string {
	arrow := "  "
	if focused {
		arrow = "→ "
	}
	return fmt.Sprintf("%s%-22s %s", arrow, f.label, f.input.View())
}

// ---- sing-box step ----
//
// Layout is mode-driven (auto vs manual). fields is rebuilt whenever
// the mode toggles so focus + commit logic stays on a single list. sbField
// is either a text input (kind == sbfText) or a small picker
// (sbfMode, sbfCleanup, sbfBool) whose selection cycles on space/left/right.

type sbFieldKind int

const (
	sbfText sbFieldKind = iota
	sbfMode
	sbfCleanup
	sbfBool
)

// sbKey identifies the semantic slot a field occupies independent of its
// rendering kind. Used by commit to fetch values by purpose.
type sbKey int

const (
	sbKeyNone sbKey = iota
	sbKeyMode
	sbKeyPath
	sbKeyConfig
	sbKeyTUNInterface
	sbKeyTUNStrictRoute
	sbKeyCleanup
)

type sbField struct {
	kind    sbFieldKind
	key     sbKey
	label   string
	text    textField // sbfText
	options []string  // sbfMode / sbfCleanup
	idx     int       // selected options index
	note    string    // dim hint rendered under the focused field
}

type singboxStep struct {
	fields          []*sbField
	focus           int
	primed          bool
	parseErr        error
	tunAdaptersBan  string // set once if legacy plural list was present
	convertErr      string
	convertMsg      string
	convertWarnings []string
}

func (s *singboxStep) Name() string { return "singbox" }

func (s *singboxStep) ensurePrimed(m *Model) {
	if s.primed {
		return
	}
	s.foldLegacyTUNAdapters(m)
	s.rebuild(m)
	s.primed = true
}

// foldLegacyTUNAdapters migrates any pre-loaded plural tun_adapters list into
// the singular tun_interface slot (first entry wins) and records a banner to
// render in View. Real Load()-ed configs are already migrated upstream; this
// branch only fires for direct struct literals (tests) or raw YAML edits.
func (s *singboxStep) foldLegacyTUNAdapters(m *Model) {
	if len(m.cfg.SingBox.TUNAdapters) == 0 {
		return
	}
	first := m.cfg.SingBox.TUNAdapters[0]
	rest := m.cfg.SingBox.TUNAdapters[1:]
	if m.cfg.SingBox.TUNInterface == "" {
		m.cfg.SingBox.TUNInterface = first
	}
	if len(rest) > 0 {
		s.tunAdaptersBan = fmt.Sprintf("tun_adapters is deprecated; using first entry %q, ignoring %d more.", first, len(rest))
	} else {
		s.tunAdaptersBan = fmt.Sprintf("tun_adapters is deprecated; migrated %q to tun_interface.", first)
	}
	m.cfg.SingBox.TUNAdapters = nil
}

// inferredMode returns the effective SingBox.ConfigMode given the current config.
// Empty config mode defaults to auto unless a manual JSON path is set
// (backwards-compat). Kept local to the step so toggling mode mid-wizard
// doesn't need a round-trip through config.Load.
func inferredMode(cfg *config.Config) string {
	switch cfg.SingBox.ConfigMode {
	case config.SingBoxConfigModeAuto, config.SingBoxConfigModeManual:
		return cfg.SingBox.ConfigMode
	}
	if strings.TrimSpace(cfg.SingBox.Config) != "" {
		return config.SingBoxConfigModeManual
	}
	return config.SingBoxConfigModeAuto
}

// rebuild wipes fields and re-populates them based on the current mode.
// Called on prime + after a mode toggle. Preserves focus on the mode picker
// (index 0) so the user keeps visible feedback as the layout changes.
func (s *singboxStep) rebuild(m *Model) {
	mode := inferredMode(m.cfg)
	m.cfg.SingBox.ConfigMode = mode

	s.fields = nil

	// 0: mode picker
	modeIdx := 0
	if mode == config.SingBoxConfigModeManual {
		modeIdx = 1
	}
	s.fields = append(s.fields, &sbField{
		kind:    sbfMode,
		key:     sbKeyMode,
		label:   "config_mode:",
		options: []string{config.SingBoxConfigModeAuto, config.SingBoxConfigModeManual},
		idx:     modeIdx,
		note:    modeNote(mode),
	})

	// 1: sing-box.exe path (always)
	s.fields = append(s.fields, &sbField{
		kind:  sbfText,
		key:   sbKeyPath,
		label: "sing-box.exe path:",
		text:  newTextField("sing-box.exe path:", m.cfg.SingBox.Path),
	})

	if mode == config.SingBoxConfigModeAuto {
		tun := m.cfg.SingBox.TUNInterface
		if tun == "" {
			tun = config.DefaultTUNInterface
		}
		s.fields = append(s.fields, &sbField{
			kind:  sbfText,
			key:   sbKeyTUNInterface,
			label: "tun_interface:",
			text:  newTextField("tun_interface:", tun),
			note:  "name of the TUN adapter sing-box creates + watchdog cleans up",
		})
		strict := true
		if m.cfg.SingBox.TUNStrictRoute != nil {
			strict = *m.cfg.SingBox.TUNStrictRoute
		}
		strictIdx := 0
		if !strict {
			strictIdx = 1
		}
		s.fields = append(s.fields, &sbField{
			kind:    sbfBool,
			key:     sbKeyTUNStrictRoute,
			label:   "tun_strict_route:",
			options: []string{"true", "false"},
			idx:     strictIdx,
			note:    "true: sing-box wins default-route races with /1 split routes",
		})
		cleanupIdx := 0
		if m.cfg.SingBox.Cleanup == config.CleanupOff {
			cleanupIdx = 1
		}
		s.fields = append(s.fields, &sbField{
			kind:    sbfCleanup,
			key:     sbKeyCleanup,
			label:   "cleanup:",
			options: []string{config.CleanupAuto, config.CleanupOff},
			idx:     cleanupIdx,
			note:    "auto: disable stale TUN before sing-box start  |  off: never touch it",
		})
	} else {
		s.fields = append(s.fields, &sbField{
			kind:  sbfText,
			key:   sbKeyConfig,
			label: "config.json path:",
			text:  newTextField("config.json path:", m.cfg.SingBox.Config),
		})
		s.fields = append(s.fields, &sbField{
			kind:  sbfText,
			key:   sbKeyTUNInterface,
			label: "tun_interface:",
			text:  newTextField("tun_interface:", ""),
			note:  "ignored in manual mode (cleanup derives the name from inbounds[type=tun].interface_name in the JSON)",
		})
	}

	if s.focus >= len(s.fields) {
		s.focus = 0
	}
	s.applyFocus()
}

func modeNote(mode string) string {
	if mode == config.SingBoxConfigModeAuto {
		return "auto: YAML policy is the source; watchdog regenerates sing-box.effective.json"
	}
	return "manual: your JSON owns routing; wizard edits metadata and can convert best-effort"
}

func (s *singboxStep) applyFocus() {
	for i, f := range s.fields {
		if f.kind != sbfText {
			continue
		}
		if i == s.focus {
			_ = f.text.input.Focus()
		} else {
			f.text.input.Blur()
		}
	}
}

func (s *singboxStep) View(m *Model) string {
	s.ensurePrimed(m)
	lines := []string{titleStyle.Render(" Sing-box "), ""}
	lines = append(lines,
		"Choose where routing policy lives. Auto mode is the normal path: the wizard",
		"edits YAML and sing-box receives generated JSON at start/profile switch.",
		"",
	)

	if s.tunAdaptersBan != "" {
		lines = append(lines, dimStyle.Render("• "+s.tunAdaptersBan), "")
	}

	for i, f := range s.fields {
		lines = append(lines, renderSbField(f, i == s.focus))
		if i == s.focus && f.note != "" {
			lines = append(lines, dimStyle.Render("    "+f.note))
		}
	}

	if m.sys.FindBinaries != nil {
		if b, ok := m.sys.FindBinaries()[discover.BinSingBox]; ok && b.Path != "" {
			lines = append(lines, "", dimStyle.Render("  hint: detected sing-box.exe at "+b.Path))
		}
	}
	if s.parseErr != nil {
		lines = append(lines,
			"",
			warnStyle.Render("Last parse attempt of config.json failed: "+s.parseErr.Error()),
			dimStyle.Render("(diagnostics only; wizard continues — you can fix the path here)"),
		)
	} else if m.sbInfo.TUNInterfaceName != "" {
		lines = append(lines,
			"",
			dimStyle.Render(fmt.Sprintf("Parsed OK. TUN interface_name in config: %q", m.sbInfo.TUNInterfaceName)),
		)
	}
	if s.convertMsg != "" {
		lines = append(lines, "", dimStyle.Render(s.convertMsg))
		for _, w := range s.convertWarnings {
			lines = append(lines, warnStyle.Render("  • "+w))
		}
	}
	if s.convertErr != "" {
		lines = append(lines, "", errStyle.Render("Convert failed: "+s.convertErr))
	}

	help := []string{
		"",
		"[tab]/[↓]   next field     [shift+tab]/[↑]   prev field",
		"[space]/[←]/[→]  cycle picker (mode / strict_route / cleanup)",
		"[enter]     commit + next step",
		"[c]         convert manual->auto (manual mode, focus on config_mode)",
		"[esc]       cancel",
	}
	lines = append(lines, help...)
	return frame(m, lines)
}

func renderSbField(f *sbField, focused bool) string {
	arrow := "  "
	if focused {
		arrow = "→ "
	}
	switch f.kind {
	case sbfText:
		return f.text.render(focused)
	case sbfMode, sbfCleanup, sbfBool:
		var b strings.Builder
		for i, opt := range f.options {
			if i > 0 {
				b.WriteString("  ")
			}
			if i == f.idx {
				b.WriteString("(•) " + opt)
			} else {
				b.WriteString("( ) " + opt)
			}
		}
		return fmt.Sprintf("%s%-22s %s", arrow, f.label, b.String())
	}
	return ""
}

func (s *singboxStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	s.ensurePrimed(m)
	// Bracketed paste (v2 default): route pasted text to the focused text
	// field so the contents land in the input instead of each character
	// being interpreted as a hotkey (pasting a path containing 'n' / 'c'
	// would otherwise advance steps or trigger Convert manual->auto).
	if p, ok := msg.(tea.PasteMsg); ok {
		if cur := s.currentField(); cur != nil && cur.kind == sbfText {
			return cur.text.update(p)
		}
		return nil
	}
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return nil
	}
	switch shortcut(k) {
	case "tab", "down":
		if n := len(s.fields); n > 0 {
			s.focus = (s.focus + 1) % n
			s.applyFocus()
		}
		return nil
	case "shift+tab", "up":
		if n := len(s.fields); n > 0 {
			s.focus = (s.focus - 1 + n) % n
			s.applyFocus()
		}
		return nil
	case "esc":
		return cancelCmd
	case "enter":
		s.commit(m)
		if idx := m.stepIndex("clients"); idx >= 0 {
			m.current = idx
		}
		return nil
	}

	cur := s.currentField()

	// Picker fields respond to left/right/space.
	if cur != nil && cur.kind != sbfText {
		switch shortcut(k) {
		case "left", "space", "right":
			step := 1
			if shortcut(k) == "left" {
				step = -1
			}
			if n := len(cur.options); n > 0 {
				cur.idx = (cur.idx + step + n) % n
				if cur.key == sbKeyMode {
					s.onModeChanged(m, cur.options[cur.idx])
				}
			}
			return nil
		case "c":
			if cur.key == sbKeyMode && inferredMode(m.cfg) == config.SingBoxConfigModeManual {
				s.runConvertManualToAuto(m)
			}
			return nil
		}
		return nil
	}

	// Text field: left at position 0 goes back to welcome.
	if cur != nil && cur.kind == sbfText && shortcut(k) == "left" {
		if cur.text.input.Position() == 0 {
			if idx := m.stepIndex("welcome"); idx >= 0 {
				m.current = idx
			}
			return nil
		}
		return cur.text.update(msg)
	}

	if cur != nil && cur.kind == sbfText {
		return cur.text.update(msg)
	}
	return nil
}

func (s *singboxStep) currentField() *sbField {
	if s.focus < 0 || s.focus >= len(s.fields) {
		return nil
	}
	return s.fields[s.focus]
}

// onModeChanged writes the new mode into the config, rebuilds fields, and
// preserves the focus index. Field values entered so far are committed into
// cfg before the rebuild so they survive the layout change.
func (s *singboxStep) onModeChanged(m *Model, newMode string) {
	s.commitFieldsOnly(m)
	m.cfg.SingBox.ConfigMode = newMode
	focus := s.focus
	s.rebuild(m)
	s.focus = focus
	s.applyFocus()
}

// commitFieldsOnly pushes current field values into cfg without advancing
// the step and without parsing the sing-box JSON.
func (s *singboxStep) commitFieldsOnly(m *Model) {
	for _, f := range s.fields {
		if f.kind != sbfText {
			continue
		}
		v := strings.TrimSpace(f.text.input.Value())
		switch f.key {
		case sbKeyPath:
			m.cfg.SingBox.Path = v
		case sbKeyConfig:
			m.cfg.SingBox.Config = v
		case sbKeyTUNInterface:
			m.cfg.SingBox.TUNInterface = v
		}
	}
	for _, f := range s.fields {
		if f.kind == sbfMode {
			m.cfg.SingBox.ConfigMode = f.options[f.idx]
		}
		if f.kind == sbfCleanup {
			m.cfg.SingBox.Cleanup = f.options[f.idx]
		}
		if f.kind == sbfBool && f.key == sbKeyTUNStrictRoute {
			m.cfg.SingBox.TUNStrictRoute = config.BoolPtr(f.options[f.idx] == "true")
		}
	}
}

// runConvertManualToAuto is wired in J9.6. When the user presses [c] on the
// mode picker in manual mode, it reads cfg.SingBox.Config, extracts what
// sbgen can re-emit (TUN name, outbounds, routing), copies non-covered bits
// into overrides.patches, switches config mode to auto, and backs up the
// original JSON.
func (s *singboxStep) runConvertManualToAuto(m *Model) {
	if m.sys.ParseSingBox == nil || m.cfg.SingBox.Config == "" {
		s.convertErr = "manual JSON path is empty"
		return
	}
	msg, warnings, err := convertManualToAuto(m.cfg, m.sys)
	if err != nil {
		s.convertErr = err.Error()
		return
	}
	s.convertErr = ""
	s.convertMsg = msg
	s.convertWarnings = warnings
	// Refresh the step to reflect the new mode + inherited fields.
	s.rebuild(m)
}

func (s *singboxStep) commit(m *Model) {
	s.commitFieldsOnly(m)
	mode := inferredMode(m.cfg)
	m.cfg.SingBox.ConfigMode = mode

	// Manual-only: clear TUN override (migrate() does this on Load — keep
	// parity so the saved YAML doesn't reintroduce dual source-of-truth).
	if mode == config.SingBoxConfigModeManual {
		m.cfg.SingBox.TUNInterface = ""
		m.cfg.SingBox.TUNStrictRoute = nil
		m.cfg.SingBox.TUNRouteAddress = nil
	}

	// Auto-only: clear the manual config path so the writer emits a clean
	// generated-config section.
	if mode == config.SingBoxConfigModeAuto {
		m.cfg.SingBox.Config = ""
	}

	if m.sys.ParseSingBox != nil && mode == config.SingBoxConfigModeManual && m.cfg.SingBox.Config != "" {
		info, err := m.sys.ParseSingBox(m.cfg.SingBox.Config)
		m.sbInfo = info
		s.parseErr = err
	} else {
		m.sbInfo = discover.SingBoxInfo{}
		s.parseErr = nil
	}
}
