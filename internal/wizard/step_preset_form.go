package wizard

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

// presetFormStep renders the add/edit form for one client scoped to a preset.
// The clientsStep populates .preset and .originalName ("" = add, non-empty =
// edit) before switching m.current — ensurePrimed then builds fields from
// preset.Variable and seeds values from discovery and/or the existing spec.
type presetFormStep struct {
	preset       *Preset
	originalName string
	primed       bool
	fields       []*formField
	focus        int
	err          string
}

// formFieldKind is the internal expanded form of PresetField: FieldAdvanced
// splits into wait_for_up / stop / adapter_watcher based on preset run_by/type.
type formFieldKind int

const (
	ffName formFieldKind = iota
	ffAdapter
	ffPort
	ffPath
	ffProfileString
	ffHint
	ffWaitForUp
	ffStop
	ffAdapterWatcher
	ffKind
)

type formField struct {
	kind  formFieldKind
	text  textField
	hints []string // dim suggestions rendered under the focused field
}

func (s *presetFormStep) Name() string { return "presetForm" }

// reset wipes per-open state. clientsStep calls openPresetForm which sets
// .preset/.originalName and flips primed=false; the next View/Update will
// rebuild fields with fresh discovery hints + prefill.
func (s *presetFormStep) reset() {
	s.primed = false
	s.focus = 0
	s.err = ""
	s.fields = nil
}

func (s *presetFormStep) ensurePrimed(m *Model) {
	if s.primed || s.preset == nil {
		return
	}
	var existing config.ClientSpec
	var haveExisting bool
	if s.originalName != "" {
		if e, ok := m.cfg.Clients[s.originalName]; ok {
			existing, haveExisting = e, true
		}
	}
	s.fields = nil
	for _, v := range s.preset.Variable {
		switch v {
		case FieldClientName:
			name := s.preset.DefaultName
			if s.originalName != "" {
				name = s.originalName
			}
			s.fields = append(s.fields, &formField{
				kind: ffName,
				text: newTextField("Client name:", name),
			})
		case FieldAdapter:
			val := s.preset.Template.Adapter
			if haveExisting && existing.Adapter != "" {
				val = existing.Adapter
			}
			s.fields = append(s.fields, &formField{
				kind:  ffAdapter,
				text:  newTextField("Adapter name:", val),
				hints: adapterHints(m.sys, s.preset.AdapterKinds),
			})
		case FieldPort:
			val := ""
			if s.preset.DefaultPort > 0 {
				val = strconv.Itoa(s.preset.DefaultPort)
			}
			if haveExisting && existing.Port > 0 {
				val = strconv.Itoa(existing.Port)
			}
			s.fields = append(s.fields, &formField{
				kind:  ffPort,
				text:  newTextField("Port:", val),
				hints: portHints(m.sys, s.preset.DefaultPort),
			})
		case FieldPath:
			val := ""
			if s.preset.BinaryKey != "" && m.sys.FindBinaries != nil {
				if b, ok := m.sys.FindBinaries()[s.preset.BinaryKey]; ok {
					val = b.Path
				}
			}
			if haveExisting && existing.Path != "" {
				val = existing.Path
			}
			s.fields = append(s.fields, &formField{
				kind: ffPath,
				text: newTextField("Binary path:", val),
			})
		case FieldProfileString:
			val := s.preset.Template.Profile
			if haveExisting && existing.Profile != "" {
				val = existing.Profile
			}
			s.fields = append(s.fields, &formField{
				kind: ffProfileString,
				text: newTextField("Profile:", val),
			})
		case FieldHint:
			val := config.DisplayClientHint(s.preset.Template.Hint)
			if haveExisting && existing.Hint != "" {
				val = config.DisplayClientHint(existing.Hint)
			}
			s.fields = append(s.fields, &formField{
				kind: ffHint,
				text: newTextField("Hint:", val),
			})
		case FieldKind:
			val := s.preset.Template.Kind
			if haveExisting && existing.Kind != "" {
				val = existing.Kind
			}
			if val == "" {
				val = config.KindGeneric
			}
			s.fields = append(s.fields, &formField{
				kind:  ffKind,
				text:  newTextField("Kind:", val),
				hints: kindHints(),
			})
		case FieldAdvanced:
			s.appendAdvancedFields(haveExisting, existing)
		}
	}
	if len(s.fields) > 0 {
		_ = s.fields[0].text.input.Focus()
	}
	s.primed = true
}

func kindHints() []string {
	return []string{
		config.KindV2rayN,
		config.KindKaring,
		config.KindHiddify,
		config.KindThrone,
		config.KindHapp,
		config.KindCisco,
		config.KindOpenVPN,
		config.KindAmneziaWG,
		config.KindGeneric,
	}
}

func (s *presetFormStep) appendAdvancedFields(haveExisting bool, existing config.ClientSpec) {
	wait := s.preset.Template.WaitForUp
	if haveExisting && existing.WaitForUp > 0 {
		wait = existing.WaitForUp
	}
	waitVal := ""
	if wait > 0 {
		waitVal = wait.String()
	}
	s.fields = append(s.fields, &formField{
		kind: ffWaitForUp,
		text: newTextField("wait_for_up:", waitVal),
	})
	if s.preset.Template.RunBy == config.RunByMaster {
		stop := s.preset.Template.Stop
		if haveExisting && existing.Stop != "" {
			stop = existing.Stop
		}
		s.fields = append(s.fields, &formField{
			kind:  ffStop,
			text:  newTextField("stop:", stop),
			hints: []string{"ctrl_break", "kill"},
		})
	}
	if s.preset.Template.Type == config.TypeTunnel {
		watch := ""
		if haveExisting && existing.AdapterWatcher {
			watch = "true"
		}
		s.fields = append(s.fields, &formField{
			kind:  ffAdapterWatcher,
			text:  newTextField("adapter_watcher:", watch),
			hints: []string{"true", "false"},
		})
	}
}

func (s *presetFormStep) View(m *Model) string {
	s.ensurePrimed(m)
	title := "Add client"
	if s.originalName != "" {
		title = "Edit client"
	}
	if s.preset != nil {
		title += " — " + s.preset.Display
	}
	lines := []string{titleStyle.Render(" " + title + " "), ""}
	if s.preset != nil {
		lines = append(lines, dimStyle.Render(s.preset.description.String()), "")
	}
	for i, f := range s.fields {
		lines = append(lines, f.text.render(i == s.focus))
		if i == s.focus && len(f.hints) > 0 {
			lines = append(lines, dimStyle.Render("    hints:"))
			for _, h := range f.hints {
				lines = append(lines, dimStyle.Render("      • "+h))
			}
		}
	}
	if s.err != "" {
		lines = append(lines, "", errStyle.Render(s.err))
	}
	lines = append(lines,
		"",
		"[tab]/[↓]  next field    [shift+tab]/[↑]  prev field",
		"[enter]    commit        [esc]  cancel (back to clients)",
	)
	return frame(m, lines)
}

func (s *presetFormStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	s.ensurePrimed(m)
	// Bracketed paste: route to the focused text field. Every preset-form
	// field carries a textField (even the Kind field — it's a text input
	// with dim hint suggestions, not a picker), so the focus index is a
	// safe route target.
	if p, ok := msg.(tea.PasteMsg); ok {
		if s.focus >= 0 && s.focus < len(s.fields) {
			s.err = ""
			return s.fields[s.focus].text.update(p)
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
			s.fields[s.focus].text.input.Blur()
			s.focus = (s.focus + 1) % n
			return s.fields[s.focus].text.input.Focus()
		}
		return nil
	case "shift+tab", "up":
		if n := len(s.fields); n > 0 {
			s.fields[s.focus].text.input.Blur()
			s.focus = (s.focus - 1 + n) % n
			return s.fields[s.focus].text.input.Focus()
		}
		return nil
	case "esc":
		s.returnToClients(m)
		return nil
	case "enter":
		if err := s.commit(m); err != nil {
			s.err = err.Error()
			return nil
		}
		s.returnToClients(m)
		return nil
	}
	if s.focus >= 0 && s.focus < len(s.fields) {
		s.err = ""
		return s.fields[s.focus].text.update(msg)
	}
	return nil
}

func (s *presetFormStep) returnToClients(m *Model) {
	s.reset()
	s.preset = nil
	s.originalName = ""
	if idx := m.stepIndex("clients"); idx >= 0 {
		m.current = idx
	}
}

// clientNameRe mirrors the existing naming convention in config.example.yaml
// ("ac-corp", "ov-home", "karing"): lowercase alnum + hyphen, must start with
// alnum. Rejects uppercase/underscore/dot so YAML keys stay clean and render
// safely in TUI columns.
var clientNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)

func (s *presetFormStep) commit(m *Model) error {
	if s.preset == nil {
		return fmt.Errorf("internal: preset not set")
	}
	// For edit, start from the existing spec so fields outside preset.Variable
	// (ShutdownTimeout, Args, etc.) survive round-trip. For add, start from
	// the preset Template. Mode+Type always come from the preset — the preset
	// is authoritative over that pair even on edit.
	var spec config.ClientSpec
	if s.originalName != "" {
		if existing, ok := m.cfg.Clients[s.originalName]; ok {
			spec = existing
		} else {
			spec = s.preset.Template
		}
	} else {
		spec = s.preset.Template
	}
	spec.RunBy = s.preset.Template.RunBy
	spec.Type = s.preset.Template.Type

	name := ""
	for _, f := range s.fields {
		v := strings.TrimSpace(f.text.input.Value())
		switch f.kind {
		case ffName:
			name = v
		case ffAdapter:
			spec.Adapter = v
		case ffPort:
			n, err := strconv.Atoi(v)
			if err != nil || n <= 0 || n > 65535 {
				return fmt.Errorf("port %q: want an integer in 1..65535", v)
			}
			spec.Port = n
		case ffPath:
			spec.Path = v
		case ffProfileString:
			spec.Profile = v
		case ffHint:
			spec.Hint = v
		case ffWaitForUp:
			if v == "" {
				spec.WaitForUp = 0
			} else {
				d, err := time.ParseDuration(v)
				if err != nil {
					return fmt.Errorf("wait_for_up %q: %v", v, err)
				}
				spec.WaitForUp = d
			}
		case ffStop:
			switch v {
			case "", config.StopCtrlBreak, config.StopKill:
				spec.Stop = v
			default:
				return fmt.Errorf("stop %q: want ctrl_break | kill (or empty)", v)
			}
		case ffAdapterWatcher:
			switch strings.ToLower(v) {
			case "", "false", "0", "no":
				spec.AdapterWatcher = false
			case "true", "1", "yes":
				spec.AdapterWatcher = true
			default:
				return fmt.Errorf("adapter_watcher %q: want true | false", v)
			}
		case ffKind:
			kv := strings.ToLower(v)
			switch kv {
			case "", config.KindGeneric, config.KindV2rayN, config.KindKaring,
				config.KindHiddify, config.KindThrone, config.KindHapp,
				config.KindCisco, config.KindOpenVPN, config.KindAmneziaWG:
				spec.Kind = kv
			default:
				return fmt.Errorf("kind %q: want one of v2rayn|karing|hiddify|throne|happ|cisco|openvpn|amneziawg|generic", v)
			}
		}
	}

	if name == "" {
		return fmt.Errorf("client name is required")
	}
	if !clientNameRe.MatchString(name) {
		return fmt.Errorf("client name %q: only [a-z0-9-], must start with [a-z0-9]", name)
	}
	if _, exists := m.cfg.Clients[name]; exists && name != s.originalName {
		return fmt.Errorf("client name %q already exists", name)
	}
	// Spec-level validation for fields the preset.Variable didn't expose.
	// Tunnel without adapter / proxy without port would blow up at orchestrator
	// start; catching it here keeps the form self-contained.
	switch spec.Type {
	case config.TypeTunnel:
		if strings.TrimSpace(spec.Adapter) == "" {
			return fmt.Errorf("adapter is required for tunnel clients")
		}
	case config.TypeProxy:
		if spec.Port <= 0 {
			return fmt.Errorf("port > 0 is required for proxy clients")
		}
	}
	if spec.RunBy == config.RunByMaster && strings.TrimSpace(spec.Path) == "" {
		return fmt.Errorf("path is required for run_by=master")
	}

	if m.cfg.Clients == nil {
		m.cfg.Clients = map[string]config.ClientSpec{}
	}
	if s.originalName != "" && s.originalName != name {
		delete(m.cfg.Clients, s.originalName)
		// Propagate rename into profile member lists so references stay valid.
		for pname, members := range m.cfg.Profiles {
			for i, mem := range members {
				if mem == s.originalName {
					members[i] = name
				}
			}
			m.cfg.Profiles[pname] = members
		}
	}
	m.cfg.Clients[name] = spec
	return nil
}

// adapterHints returns adapter names from discovery filtered by the preset's
// AdapterKinds. Empty kinds falls back to all non-physical / non-loopback
// adapters.
func adapterHints(sys System, kinds []discover.AdapterKind) []string {
	if sys.Adapters == nil {
		return nil
	}
	var out []string
	for _, a := range sys.Adapters() {
		if len(kinds) == 0 {
			if a.Kind == discover.KindPhysical || a.Kind == discover.KindLoopback {
				continue
			}
		} else if !matchesAny(a.Kind, kinds) {
			continue
		}
		out = append(out, a.Name)
	}
	return out
}

func matchesAny(k discover.AdapterKind, kinds []discover.AdapterKind) bool {
	for _, want := range kinds {
		if k == want {
			return true
		}
	}
	return false
}

// portHints formats ListeningPorts plus the preset default. Default is always
// surfaced (even when nothing is listening) so the user sees the recommended
// value; when it's already in the listening set we don't duplicate.
func portHints(sys System, defaultPort int) []string {
	var out []string
	seen := map[int]bool{}
	if sys.ListeningPorts != nil {
		for _, p := range sys.ListeningPorts() {
			if seen[p.Port] {
				continue
			}
			seen[p.Port] = true
			if p.ProcessName != "" {
				out = append(out, fmt.Sprintf("%d (%s)", p.Port, p.ProcessName))
			} else {
				out = append(out, strconv.Itoa(p.Port))
			}
		}
	}
	if defaultPort > 0 && !seen[defaultPort] {
		out = append(out, fmt.Sprintf("%d (preset default)", defaultPort))
	}
	return out
}
