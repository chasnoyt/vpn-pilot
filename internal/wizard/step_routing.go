package wizard

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/config"
)

// routingStep edits cfg.Routing in auto config mode. Manual config mode is a
// pass-through: routing belongs to the user's JSON there. List mode shows
// the default route and all declared rules; [a]/[e] opens the rule
// editor, [x] deletes, [d] cycles the default route.
type routingStep struct {
	mode routingMode

	// list state
	listFocus int // -1 = default line, 0..N-1 = rule rows

	// editor state (per-open)
	editIdx       int // index into cfg.Routing.Rules, -1 for add
	editFocus     int
	editDomain    textField
	editIPCidr    textField
	editProcess   textField
	editOutbounds []string // outbound options (picker)
	editOutboundI int
	editErr       string
}

type routingMode int

const (
	routingModeList routingMode = iota
	routingModeEditor
)

func (s *routingStep) Name() string { return "routing" }

// ---- list view ----

func (s *routingStep) View(m *Model) string {
	if inferredMode(m.cfg) == config.SingBoxConfigModeManual {
		return s.viewManualPassThrough(m)
	}
	if s.mode == routingModeEditor {
		return s.viewEditor(m)
	}
	return s.viewList(m)
}

func (s *routingStep) viewManualPassThrough(m *Model) string {
	lines := []string{
		titleStyle.Render(" Routing "),
		"",
		dimStyle.Render("Manual config mode: routing lives in your sing-box JSON."),
		"",
		"Switch to auto config mode on the sing-box step to edit routing here.",
		"",
		"[n] / [enter]   next step     [←]   back     [esc]   cancel",
	}
	return frame(m, lines)
}

func (s *routingStep) viewList(m *Model) string {
	rules := m.cfg.Routing.Rules
	defaultOut := m.cfg.Routing.Default
	if defaultOut == "" {
		defaultOut = dimStyle.Render("(unset — falls back to first tunnel / first proxy / direct)")
	}
	lines := []string{
		titleStyle.Render(" Routing "),
		"",
		"Auto mode turns these high-level routes into sing-box outbounds.",
		"via:<client> targets the client's adapter or proxy port. First match wins.",
		"",
	}
	defaultLine := fmt.Sprintf("  %-14s %s", "default route:", defaultOut)
	if s.listFocus == -1 {
		defaultLine = "→ " + strings.TrimPrefix(defaultLine, "  ")
	}
	lines = append(lines, defaultLine, "")
	if len(rules) == 0 {
		lines = append(lines, dimStyle.Render("  (no rules yet — press [a] to add)"))
	} else {
		lines = append(lines, "  rules:")
		for i, r := range rules {
			marker := "  "
			if i == s.listFocus {
				marker = "→ "
			}
			lines = append(lines, fmt.Sprintf("%s  %s  →  %s", marker, summarizeMatch(r.Match), r.Outbound))
		}
	}
	lines = append(lines,
		"",
		"[d] cycle default route  [a] add rule  [e] edit  [x] delete",
		"[n] next step  [←] back  [esc] cancel",
	)
	return frame(m, lines)
}

func summarizeMatch(m config.RouteMatch) string {
	parts := []string{}
	if len(m.DomainSuffix) > 0 {
		parts = append(parts, fmt.Sprintf("domain_suffix=%s", strings.Join(m.DomainSuffix, ",")))
	}
	if len(m.IPCidr) > 0 {
		parts = append(parts, fmt.Sprintf("ip_cidr=%s", strings.Join(m.IPCidr, ",")))
	}
	if len(m.ProcessName) > 0 {
		parts = append(parts, fmt.Sprintf("process=%s", strings.Join(m.ProcessName, ",")))
	}
	if len(m.GeoIP) > 0 {
		parts = append(parts, fmt.Sprintf("geoip=%s", strings.Join(m.GeoIP, ",")))
	}
	if len(parts) == 0 {
		return "(empty match)"
	}
	return strings.Join(parts, " ")
}

// ---- editor view ----

func (s *routingStep) viewEditor(m *Model) string {
	title := "Add rule"
	if s.editIdx >= 0 {
		title = fmt.Sprintf("Edit rule #%d", s.editIdx+1)
	}
	lines := []string{titleStyle.Render(" " + title + " "), ""}

	rows := []struct {
		label string
		value string
	}{
		{"domain_suffix:", s.editDomain.input.View()},
		{"ip_cidr:", s.editIPCidr.input.View()},
		{"process_name:", s.editProcess.input.View()},
	}
	for i, r := range rows {
		arrow := "  "
		if i == s.editFocus {
			arrow = "→ "
		}
		lines = append(lines, fmt.Sprintf("%s%-14s %s", arrow, r.label, r.value))
		if i == s.editFocus {
			lines = append(lines, dimStyle.Render("    comma-separated list"))
		}
	}

	// Outbound picker row.
	arrow := "  "
	if s.editFocus == 3 {
		arrow = "→ "
	}
	var picker strings.Builder
	for i, opt := range s.editOutbounds {
		if i > 0 {
			picker.WriteString("  ")
		}
		if i == s.editOutboundI {
			picker.WriteString("(•) " + opt)
		} else {
			picker.WriteString("( ) " + opt)
		}
	}
	lines = append(lines, fmt.Sprintf("%s%-14s %s", arrow, "outbound:", picker.String()))
	if s.editFocus == 3 {
		lines = append(lines, dimStyle.Render("    [space]/[←]/[→] cycle target"))
	}

	if s.editErr != "" {
		lines = append(lines, "", errStyle.Render(s.editErr))
	}
	lines = append(lines,
		"",
		"[tab]/[↓]  next  [shift+tab]/[↑]  prev",
		"[enter]    commit  [esc]  cancel",
	)
	return frame(m, lines)
}

// ---- update ----

func (s *routingStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	// Bracketed paste: only the editor's three CSV text fields are paste
	// targets. Pass-through (manual config mode) and the rule list have no
	// input to receive the content.
	if p, ok := msg.(tea.PasteMsg); ok {
		if inferredMode(m.cfg) == config.SingBoxConfigModeManual || s.mode != routingModeEditor {
			return nil
		}
		switch s.editFocus {
		case 0:
			s.editErr = ""
			return s.editDomain.update(p)
		case 1:
			s.editErr = ""
			return s.editIPCidr.update(p)
		case 2:
			s.editErr = ""
			return s.editProcess.update(p)
		}
		return nil
	}
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return nil
	}
	if inferredMode(m.cfg) == config.SingBoxConfigModeManual {
		return s.updateManualPassThrough(m, k)
	}
	if s.mode == routingModeEditor {
		return s.updateEditor(m, k)
	}
	return s.updateList(m, k)
}

func (s *routingStep) updateManualPassThrough(m *Model, k tea.KeyMsg) tea.Cmd {
	switch shortcut(k) {
	case "n", "enter":
		if idx := m.stepIndex("supervisor"); idx >= 0 {
			m.current = idx
		}
	case "left":
		if idx := m.stepIndex("defaultProfile"); idx >= 0 {
			m.current = idx
		}
	case "esc":
		return cancelCmd
	}
	return nil
}

func (s *routingStep) updateList(m *Model, k tea.KeyMsg) tea.Cmd {
	rules := m.cfg.Routing.Rules
	switch shortcut(k) {
	case "up", "k":
		if s.listFocus == -1 {
			if n := len(rules); n > 0 {
				s.listFocus = n - 1
			}
		} else {
			s.listFocus--
			if s.listFocus < -1 {
				s.listFocus = -1
			}
		}
	case "down", "j":
		if n := len(rules); n > 0 {
			if s.listFocus < n-1 {
				s.listFocus++
			}
		}
	case "d":
		m.cfg.Routing.Default = cycleOutbound(m.cfg.Routing.Default, outboundOptions(m.cfg))
	case "a":
		s.openEditor(m, -1)
	case "e":
		if s.listFocus >= 0 && s.listFocus < len(rules) {
			s.openEditor(m, s.listFocus)
		}
	case "x":
		if s.listFocus >= 0 && s.listFocus < len(rules) {
			m.cfg.Routing.Rules = append(rules[:s.listFocus], rules[s.listFocus+1:]...)
			if s.listFocus >= len(m.cfg.Routing.Rules) {
				s.listFocus = len(m.cfg.Routing.Rules) - 1
			}
		}
	case "n":
		if idx := m.stepIndex("supervisor"); idx >= 0 {
			m.current = idx
		}
	case "left":
		if idx := m.stepIndex("defaultProfile"); idx >= 0 {
			m.current = idx
		}
	case "esc":
		return cancelCmd
	}
	return nil
}

func (s *routingStep) updateEditor(m *Model, k tea.KeyMsg) tea.Cmd {
	total := 4 // domain / ip / process / outbound
	switch shortcut(k) {
	case "tab", "down":
		s.editFocus = (s.editFocus + 1) % total
		s.syncEditorFocus()
		return nil
	case "shift+tab", "up":
		s.editFocus = (s.editFocus - 1 + total) % total
		s.syncEditorFocus()
		return nil
	case "esc":
		s.mode = routingModeList
		return nil
	case "enter":
		if err := s.commitEditor(m); err != nil {
			s.editErr = err.Error()
			return nil
		}
		s.mode = routingModeList
		return nil
	}
	if s.editFocus == 3 {
		switch shortcut(k) {
		case "left", "space", "right":
			step := 1
			if shortcut(k) == "left" {
				step = -1
			}
			if n := len(s.editOutbounds); n > 0 {
				s.editOutboundI = (s.editOutboundI + step + n) % n
			}
		}
		return nil
	}
	s.editErr = ""
	switch s.editFocus {
	case 0:
		return s.editDomain.update(k)
	case 1:
		return s.editIPCidr.update(k)
	case 2:
		return s.editProcess.update(k)
	}
	return nil
}

func (s *routingStep) syncEditorFocus() {
	s.editDomain.input.Blur()
	s.editIPCidr.input.Blur()
	s.editProcess.input.Blur()
	switch s.editFocus {
	case 0:
		_ = s.editDomain.input.Focus()
	case 1:
		_ = s.editIPCidr.input.Focus()
	case 2:
		_ = s.editProcess.input.Focus()
	}
}

func (s *routingStep) openEditor(m *Model, idx int) {
	s.editIdx = idx
	s.editErr = ""
	s.editFocus = 0
	s.editOutbounds = outboundOptions(m.cfg)
	s.editOutboundI = 0

	var rule config.RouteRule
	if idx >= 0 && idx < len(m.cfg.Routing.Rules) {
		rule = m.cfg.Routing.Rules[idx]
	}
	s.editDomain = newTextField("domain_suffix:", strings.Join(rule.Match.DomainSuffix, ","))
	s.editIPCidr = newTextField("ip_cidr:", strings.Join(rule.Match.IPCidr, ","))
	s.editProcess = newTextField("process_name:", strings.Join(rule.Match.ProcessName, ","))
	if rule.Outbound != "" {
		for i, o := range s.editOutbounds {
			if o == rule.Outbound {
				s.editOutboundI = i
				break
			}
		}
	}
	s.syncEditorFocus()
	s.mode = routingModeEditor
}

func (s *routingStep) commitEditor(m *Model) error {
	match := config.RouteMatch{
		DomainSuffix: splitCSV(s.editDomain.input.Value()),
		IPCidr:       splitCSV(s.editIPCidr.input.Value()),
		ProcessName:  splitCSV(s.editProcess.input.Value()),
	}
	if len(match.DomainSuffix) == 0 && len(match.IPCidr) == 0 && len(match.ProcessName) == 0 {
		return fmt.Errorf("rule must declare at least one of domain_suffix / ip_cidr / process_name")
	}
	if s.editOutboundI < 0 || s.editOutboundI >= len(s.editOutbounds) {
		return fmt.Errorf("outbound is required")
	}
	outbound := s.editOutbounds[s.editOutboundI]
	rule := config.RouteRule{Match: match, Outbound: outbound}
	if s.editIdx >= 0 && s.editIdx < len(m.cfg.Routing.Rules) {
		m.cfg.Routing.Rules[s.editIdx] = rule
	} else {
		m.cfg.Routing.Rules = append(m.cfg.Routing.Rules, rule)
	}
	return nil
}

// outboundOptions returns the set of outbound refs the user can assign: the
// two reserved keywords plus `via:<client>` for every declared client.
// Keeps order deterministic so the picker doesn't jump around between
// openings.
func outboundOptions(cfg *config.Config) []string {
	out := []string{"direct", "block"}
	for _, name := range sortedClientNames(cfg.Clients) {
		out = append(out, "via:"+name)
	}
	return out
}

// cycleOutbound advances cur one step through options, wrapping around. "" is
// treated as "before the first option" — one press moves into the list.
func cycleOutbound(cur string, options []string) string {
	if len(options) == 0 {
		return cur
	}
	for i, opt := range options {
		if opt == cur {
			return options[(i+1)%len(options)]
		}
	}
	return options[0]
}

func splitCSV(v string) []string {
	v = strings.TrimSpace(v)
	if v == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	var out []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
