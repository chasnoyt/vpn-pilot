package wizard

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/config"
)

// customClientStep is the full free-form client editor for clients that don't
// map to any preset. run_by and type are cycling selectors: type controls the
// routing surface (adapter or port), run_by controls only who starts the
// client. kind stays diagnostic/UX-only.
type customClientStep struct {
	originalName string
	primed       bool
	fields       []customField
	focus        int
	err          string
}

// customFieldKind identifies each field slot. Unlike formFieldKind (preset
// form), this set includes cycling-select kinds for run_by/type and
// CLI-specific fields.
type customFieldKind int

const (
	cfName            customFieldKind = iota
	cfMode                            // cycling select: user/master/cli
	cfType                            // cycling select: tunnel/proxy
	cfKind                            // text+hints: diagnostic-only identity
	cfAdapter                         // text: required for tunnel type
	cfPort                            // text: required for proxy type
	cfPath                            // text: required for run_by=master
	cfStop                            // text+hints: run_by=master
	cfCLI                             // text: required for run_by=cli
	cfConnectArgs                     // text (csv): required for run_by=cli
	cfDisconnectArgs                  // text (csv): optional for run_by=cli
	cfProfile                         // text: optional
	cfHint                            // text: optional
	cfWaitForUp                       // text: optional
	cfAdapterWatcher                  // text+hints: optional for tunnel
	cfShutdownTimeout                 // text: optional for master/cli
)

// customField is either a cycling select (options != nil) or a text input.
type customField struct {
	kind    customFieldKind
	label   string
	text    textField // text input (options == nil only)
	options []string  // non-nil → cycling select
	optIdx  int       // current index in options
	hints   []string  // dim suggestions shown below focused text field
}

func (f *customField) value() string {
	if len(f.options) > 0 {
		return f.options[f.optIdx]
	}
	return f.text.input.Value()
}

func (f *customField) cycleForward() {
	if n := len(f.options); n > 0 {
		f.optIdx = (f.optIdx + 1) % n
	}
}

func (f *customField) cycleBack() {
	if n := len(f.options); n > 0 {
		f.optIdx = (f.optIdx - 1 + n) % n
	}
}

func (f *customField) render(focused bool) string {
	arrow := "  "
	if focused {
		arrow = "→ "
	}
	if len(f.options) > 0 {
		parts := make([]string, len(f.options))
		for i, o := range f.options {
			if i == f.optIdx {
				parts[i] = "[" + o + "]"
			} else {
				parts[i] = o
			}
		}
		return fmt.Sprintf("%s%-28s %s", arrow, f.label, strings.Join(parts, "  "))
	}
	return fmt.Sprintf("%s%-28s %s", arrow, f.label, f.text.input.View())
}

var (
	customRunByOptions = []string{config.RunByUser, config.RunByMaster, config.RunByCLI}
	customTypeOptions  = []string{config.TypeTunnel, config.TypeProxy}
)

func (s *customClientStep) Name() string { return "customClient" }

func (s *customClientStep) reset() {
	s.primed = false
	s.focus = 0
	s.err = ""
	s.fields = nil
}

func (s *customClientStep) ensurePrimed(m *Model) {
	if s.primed {
		return
	}
	var ex config.ClientSpec
	var haveEx bool
	if s.originalName != "" {
		if e, ok := m.cfg.Clients[s.originalName]; ok {
			ex, haveEx = e, true
		}
	}

	runByIdx := 0
	if haveEx {
		for i, opt := range customRunByOptions {
			if opt == ex.RunBy {
				runByIdx = i
				break
			}
		}
	}
	typeIdx := 0
	if haveEx {
		for i, opt := range customTypeOptions {
			if opt == ex.Type {
				typeIdx = i
				break
			}
		}
	}

	nameVal := s.originalName
	kindVal := config.KindGeneric
	adapterVal, portVal, pathVal, stopVal := "", "", "", ""
	cliVal, connectArgsVal, disconnectArgsVal := "", "", ""
	profileVal, hintVal, waitVal, adapterWatcherVal, shutdownVal := "", "", "", "", ""

	if haveEx {
		adapterVal = ex.Adapter
		if ex.Kind != "" {
			kindVal = ex.Kind
		}
		if ex.Port > 0 {
			portVal = strconv.Itoa(ex.Port)
		}
		pathVal = ex.Path
		stopVal = ex.Stop
		cliVal = ex.CLI
		connectArgsVal = strings.Join(ex.ConnectArgs, ",")
		disconnectArgsVal = strings.Join(ex.DisconnectArgs, ",")
		profileVal = ex.Profile
		hintVal = config.DisplayClientHint(ex.Hint)
		if ex.WaitForUp > 0 {
			waitVal = ex.WaitForUp.String()
		}
		if ex.AdapterWatcher {
			adapterWatcherVal = "true"
		}
		if ex.ShutdownTimeout > 0 {
			shutdownVal = ex.ShutdownTimeout.String()
		}
	}

	s.fields = []customField{
		{kind: cfName, label: "client name:", text: newTextField("", nameVal)},
		{kind: cfMode, label: "run_by:", options: customRunByOptions, optIdx: runByIdx},
		{kind: cfType, label: "type:", options: customTypeOptions, optIdx: typeIdx},
		{kind: cfKind, label: "kind (diagnostic):", text: newTextField("", kindVal),
			hints: kindHints()},
		{kind: cfAdapter, label: "adapter (tunnel):", text: newTextField("", adapterVal),
			hints: adapterHints(m.sys, nil)},
		{kind: cfPort, label: "port (proxy):", text: newTextField("", portVal),
			hints: portHints(m.sys, 0)},
		{kind: cfPath, label: "path (master):", text: newTextField("", pathVal)},
		{kind: cfStop, label: "stop (master):", text: newTextField("", stopVal),
			hints: []string{"ctrl_break", "kill"}},
		{kind: cfCLI, label: "cli (run_by=cli):", text: newTextField("", cliVal)},
		{kind: cfConnectArgs, label: "connect_args csv:", text: newTextField("", connectArgsVal)},
		{kind: cfDisconnectArgs, label: "disconnect_args csv:", text: newTextField("", disconnectArgsVal)},
		{kind: cfProfile, label: "profile:", text: newTextField("", profileVal)},
		{kind: cfHint, label: "hint:", text: newTextField("", hintVal)},
		{kind: cfWaitForUp, label: "wait_for_up:", text: newTextField("", waitVal)},
		{kind: cfAdapterWatcher, label: "adapter_watcher (tunnel):", text: newTextField("", adapterWatcherVal),
			hints: []string{"true", "false"}},
		{kind: cfShutdownTimeout, label: "shutdown_timeout:", text: newTextField("", shutdownVal)},
	}
	// Focus the first text field (skip cycling selects at the top if any).
	for i := range s.fields {
		if len(s.fields[i].options) == 0 {
			_ = s.fields[i].text.input.Focus()
			s.focus = i
			break
		}
	}
	s.primed = true
}

func (s *customClientStep) View(m *Model) string {
	s.ensurePrimed(m)
	title := "Add client — custom"
	if s.originalName != "" {
		title = "Edit client — custom"
	}
	lines := []string{
		titleStyle.Render(" " + title + " "),
		"",
		"type chooses the check signal sing-box consumes: adapter for tunnel, port for",
		"proxy. run_by only chooses who starts the client. kind is diagnostic.",
		"",
	}
	for i := range s.fields {
		f := &s.fields[i]
		lines = append(lines, f.render(i == s.focus))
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
		"[→]/[space]  cycle select forward    [←]  cycle back",
		"[enter]    commit        [esc]  cancel (back to clients)",
	)
	return frame(m, lines)
}

func (s *customClientStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	s.ensurePrimed(m)
	// Bracketed paste: route only when the focused field is a text input.
	// Picker fields (len(options) > 0) have no textinput to receive the
	// content — drop silently rather than guessing.
	if p, ok := msg.(tea.PasteMsg); ok {
		if s.focus >= 0 && s.focus < len(s.fields) {
			f := &s.fields[s.focus]
			if len(f.options) == 0 {
				s.err = ""
				return f.text.update(p)
			}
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
			if len(s.fields[s.focus].options) == 0 {
				s.fields[s.focus].text.input.Blur()
			}
			s.focus = (s.focus + 1) % n
			if len(s.fields[s.focus].options) == 0 {
				return s.fields[s.focus].text.input.Focus()
			}
		}
		return nil
	case "shift+tab", "up":
		if n := len(s.fields); n > 0 {
			if len(s.fields[s.focus].options) == 0 {
				s.fields[s.focus].text.input.Blur()
			}
			s.focus = (s.focus - 1 + n) % n
			if len(s.fields[s.focus].options) == 0 {
				return s.fields[s.focus].text.input.Focus()
			}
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
		f := &s.fields[s.focus]
		if len(f.options) > 0 {
			switch shortcut(k) {
			case "right", "space":
				f.cycleForward()
				s.err = ""
			case "left":
				f.cycleBack()
				s.err = ""
			}
		} else {
			s.err = ""
			return f.text.update(msg)
		}
	}
	return nil
}

func (s *customClientStep) returnToClients(m *Model) {
	s.reset()
	s.originalName = ""
	if idx := m.stepIndex("clients"); idx >= 0 {
		m.current = idx
	}
}

func (s *customClientStep) commit(m *Model) error {
	name := ""
	runBy := ""
	ctype := ""
	var spec config.ClientSpec
	if s.originalName != "" {
		if existing, ok := m.cfg.Clients[s.originalName]; ok {
			spec = existing
		}
	}

	for i := range s.fields {
		f := &s.fields[i]
		v := strings.TrimSpace(f.value())
		switch f.kind {
		case cfName:
			name = v
		case cfMode:
			runBy = v
			spec.RunBy = v
		case cfType:
			ctype = v
			spec.Type = v
		case cfKind:
			kv := strings.ToLower(v)
			switch kv {
			case "", config.KindGeneric, config.KindV2rayN, config.KindKaring,
				config.KindHiddify, config.KindThrone, config.KindHapp,
				config.KindCisco, config.KindOpenVPN, config.KindAmneziaWG:
				spec.Kind = kv
			default:
				return fmt.Errorf("kind %q: want one of v2rayn|karing|hiddify|throne|happ|cisco|openvpn|amneziawg|generic", v)
			}
		case cfAdapter:
			spec.Adapter = v
		case cfPort:
			if v == "" {
				spec.Port = 0
			} else {
				n, err := strconv.Atoi(v)
				if err != nil || n <= 0 || n > 65535 {
					return fmt.Errorf("port %q: want integer in 1..65535", v)
				}
				spec.Port = n
			}
		case cfPath:
			spec.Path = v
		case cfStop:
			switch v {
			case "", config.StopCtrlBreak, config.StopKill:
				spec.Stop = v
			default:
				return fmt.Errorf("stop %q: want ctrl_break | kill (or empty)", v)
			}
		case cfCLI:
			spec.CLI = v
		case cfConnectArgs:
			if v == "" {
				spec.ConnectArgs = nil
			} else {
				parts := strings.Split(v, ",")
				for j := range parts {
					parts[j] = strings.TrimSpace(parts[j])
				}
				spec.ConnectArgs = parts
			}
		case cfDisconnectArgs:
			if v == "" {
				spec.DisconnectArgs = nil
			} else {
				parts := strings.Split(v, ",")
				for j := range parts {
					parts[j] = strings.TrimSpace(parts[j])
				}
				spec.DisconnectArgs = parts
			}
		case cfProfile:
			spec.Profile = v
		case cfHint:
			spec.Hint = v
		case cfWaitForUp:
			if v == "" {
				spec.WaitForUp = 0
			} else {
				d, err := time.ParseDuration(v)
				if err != nil {
					return fmt.Errorf("wait_for_up %q: %v", v, err)
				}
				spec.WaitForUp = d
			}
		case cfAdapterWatcher:
			switch strings.ToLower(v) {
			case "", "false", "0", "no":
				spec.AdapterWatcher = false
			case "true", "1", "yes":
				spec.AdapterWatcher = true
			default:
				return fmt.Errorf("adapter_watcher %q: want true | false", v)
			}
		case cfShutdownTimeout:
			if v == "" {
				spec.ShutdownTimeout = 0
			} else {
				d, err := time.ParseDuration(v)
				if err != nil {
					return fmt.Errorf("shutdown_timeout %q: %v", v, err)
				}
				spec.ShutdownTimeout = d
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

	switch runBy {
	case config.RunByMaster:
		if strings.TrimSpace(spec.Path) == "" {
			return fmt.Errorf("path is required for run_by=master")
		}
	case config.RunByCLI:
		if strings.TrimSpace(spec.CLI) == "" {
			return fmt.Errorf("cli is required for run_by=cli")
		}
		if len(spec.ConnectArgs) == 0 {
			return fmt.Errorf("connect_args is required for run_by=cli")
		}
	}

	switch ctype {
	case config.TypeTunnel:
		if strings.TrimSpace(spec.Adapter) == "" {
			return fmt.Errorf("adapter is required for tunnel type")
		}
	case config.TypeProxy:
		if spec.Port <= 0 {
			return fmt.Errorf("port > 0 is required for proxy type")
		}
	}

	if m.cfg.Clients == nil {
		m.cfg.Clients = map[string]config.ClientSpec{}
	}
	if s.originalName != "" && s.originalName != name {
		delete(m.cfg.Clients, s.originalName)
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
