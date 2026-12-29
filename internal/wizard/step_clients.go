package wizard

import (
	"fmt"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/config"
)

// clientsStep edits cfg.Clients. In the current architecture every client is
// an underlay surface consumed by sing-box: tunnel clients expose an adapter,
// proxy clients expose a local port. run_by only says who starts the client.
type clientsStep struct {
	mode   clientsMode
	focus  int // row in the client list (0..len(names)-1)
	picker int // row in the preset list (0..len(Presets)-1)

	// Selection latched by the picker so tests and follow-up steps can inspect
	// which path opened the form.
	selectedPresetID string
	wantCustom       bool
}

type clientsMode int

const (
	clientsModeList clientsMode = iota
	clientsModePicker
)

func (s *clientsStep) Name() string { return "clients" }

func (s *clientsStep) View(m *Model) string {
	if s.mode == clientsModePicker {
		return s.viewPicker(m)
	}
	return s.viewList(m)
}

func (s *clientsStep) viewList(m *Model) string {
	names := sortedClientNames(m.cfg.Clients)
	if s.focus >= len(names) {
		s.focus = 0
	}
	lines := []string{
		titleStyle.Render(" Underlay clients "),
		"",
		clientInventoryLine(m.cfg),
		"sing-box consumes tunnel clients through bind_interface and proxy clients",
		"through 127.0.0.1:<port>. kind is diagnostic only.",
		"",
	}
	if len(names) == 0 {
		lines = append(lines, dimStyle.Render("  (none yet — press [a] to add one from a preset)"))
	} else {
		for i, n := range names {
			spec := m.cfg.Clients[n]
			row := renderClientRow(n, spec)
			if i == s.focus {
				row = "→ " + row
			} else {
				row = "  " + row
			}
			lines = append(lines, row)
		}
	}
	lines = append(lines,
		"",
		"[a] add from preset  [e] edit  [x] delete",
		"[n] next step  [←] back  [esc] cancel",
	)
	return frame(m, lines)
}

func (s *clientsStep) viewPicker(m *Model) string {
	if s.picker >= len(Presets) {
		s.picker = 0
	}
	lines := []string{
		titleStyle.Render(" Add client — pick a preset "),
		"",
		"Pick the closest product shape. You can still edit name, check signal, hint,",
		"and diagnostic kind before it lands in config.yaml.",
		"",
	}
	for i, p := range Presets {
		marker := "  "
		if i == s.picker {
			marker = "→ "
		}
		mode := p.Template.RunBy + "/" + p.Template.Type
		header := fmt.Sprintf("%s%-26s %s  %s", marker, p.Display, dimStyle.Render(mode), dimStyle.Render("kind="+p.Template.Kind))
		lines = append(lines, header)
		lines = append(lines, dimStyle.Render("    "+p.description.String()))
	}
	lines = append(lines,
		"",
		"[↑/↓] navigate  [enter] pick preset",
		"[c] custom client (empty form)  [esc] back to client list",
	)
	return frame(m, lines)
}

func (s *clientsStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return nil
	}
	if s.mode == clientsModePicker {
		return s.updatePicker(m, k)
	}
	return s.updateList(m, k)
}

func (s *clientsStep) updateList(m *Model, k tea.KeyMsg) tea.Cmd {
	names := sortedClientNames(m.cfg.Clients)
	switch shortcut(k) {
	case "up", "k":
		if n := len(names); n > 0 {
			s.focus = (s.focus - 1 + n) % n
		}
	case "down", "j":
		if n := len(names); n > 0 {
			s.focus = (s.focus + 1) % n
		}
	case "a":
		s.mode = clientsModePicker
		s.picker = 0
		s.selectedPresetID = ""
		s.wantCustom = false
	case "e":
		if s.focus >= 0 && s.focus < len(names) {
			target := names[s.focus]
			if p := Match(m.cfg.Clients[target]); p != nil {
				m.openPresetForm(p, target)
			} else {
				m.openCustomForm(target)
			}
		}
	case "x":
		if s.focus >= 0 && s.focus < len(names) {
			target := names[s.focus]
			delete(m.cfg.Clients, target)
			for pname, members := range m.cfg.Profiles {
				kept := members[:0]
				for _, mem := range members {
					if mem != target {
						kept = append(kept, mem)
					}
				}
				m.cfg.Profiles[pname] = kept
			}
			if remaining := len(m.cfg.Clients); remaining > 0 && s.focus >= remaining {
				s.focus = remaining - 1
			}
		}
	case "n":
		if idx := m.stepIndex("profiles"); idx >= 0 {
			m.current = idx
		}
	case "left":
		if idx := m.stepIndex("singbox"); idx >= 0 {
			m.current = idx
		}
	case "esc":
		return cancelCmd
	}
	return nil
}

func (s *clientsStep) updatePicker(m *Model, k tea.KeyMsg) tea.Cmd {
	switch shortcut(k) {
	case "up", "k":
		if n := len(Presets); n > 0 {
			s.picker = (s.picker - 1 + n) % n
		}
	case "down", "j":
		if n := len(Presets); n > 0 {
			s.picker = (s.picker + 1) % n
		}
	case "enter":
		// Latch the chosen preset, drop picker-mode, and hand off to the
		// preset-form step. When the form returns (via esc or commit) the
		// user lands back in list mode with cfg.Clients already updated if
		// the form committed.
		s.mode = clientsModeList
		if s.picker >= 0 && s.picker < len(Presets) {
			p := &Presets[s.picker]
			s.selectedPresetID = p.ID
			m.openPresetForm(p, "")
		}
	case "c":
		s.wantCustom = true
		s.mode = clientsModeList
		m.openCustomForm("")
	case "esc":
		s.mode = clientsModeList
		s.selectedPresetID = ""
		s.wantCustom = false
	}
	return nil
}

// renderClientRow formats a one-line summary of a ClientSpec for the list
// view: "name run_by/type kind surface". Source is adapter (tunnel) or port
// (proxy), mirroring the generator's outbound shape.
func renderClientRow(name string, spec config.ClientSpec) string {
	source := ""
	switch spec.Type {
	case config.TypeTunnel:
		source = "adapter: " + spec.Adapter
	case config.TypeProxy:
		if spec.Port > 0 {
			source = fmt.Sprintf("port %d", spec.Port)
		}
	}
	kind := config.NormalizeKind(spec.Kind)
	return fmt.Sprintf("%-18s %-13s %-10s %s",
		name,
		strings.Join([]string{spec.RunBy, spec.Type}, "/"),
		"kind="+kind,
		dimStyle.Render(source),
	)
}

func clientInventoryLine(cfg *config.Config) string {
	tunnels, proxies := clientTypeCounts(cfg)
	runUser, runMaster, runCLI := clientRunByCounts(cfg)
	return fmt.Sprintf("%d declared in %d profile(s): %d tunnel, %d proxy; run_by user/master/cli = %d/%d/%d.",
		len(cfg.Clients), len(cfg.Profiles), tunnels, proxies, runUser, runMaster, runCLI)
}

// sortedClientNames returns keys of cs in a stable order — shared by viewList
// and tests so focus indexing is deterministic.
func sortedClientNames(cs map[string]config.ClientSpec) []string {
	out := make([]string, 0, len(cs))
	for n := range cs {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}
