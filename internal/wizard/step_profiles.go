package wizard

import (
	"fmt"
	"sort"
	"strings"

	tea "charm.land/bubbletea/v2"
)

// profilesStep is the editor for cfg.Profiles. List mode shows declared
// profiles; [a] opens the per-profile editor in add mode, [e] in edit mode,
// [x] deletes. The per-profile editor contains a name field and a
// multi-select checklist of all declared clients (space toggles, shift+↑/↓
// reorders rows).
type profilesStep struct {
	mode      profilesMode
	listFocus int

	// Editor state — reset each time [a]/[e] is pressed.
	editOrigName string
	nameFld      textField
	clients      []profileClientRow
	editFocus    int // 0 = name field, 1..N = client rows
	editErr      string
}

type profilesMode int

const (
	profilesModeList profilesMode = iota
	profilesModeEditor
)

type profileClientRow struct {
	name    string
	checked bool
}

func (s *profilesStep) Name() string { return "profiles" }

// ---- list view ----

func (s *profilesStep) View(m *Model) string {
	if s.mode == profilesModeEditor {
		return s.viewEditor(m)
	}
	return s.viewList(m)
}

func (s *profilesStep) viewList(m *Model) string {
	names := sortedProfileNames(m.cfg.Profiles)
	if s.listFocus >= len(names) {
		s.listFocus = 0
	}
	lines := []string{
		titleStyle.Render(" Profiles "),
		"",
		fmt.Sprintf("%d declared. A profile is just an ordered set of underlay clients.", len(m.cfg.Profiles)),
		"Switching profiles changes which generated outbounds are available in auto mode.",
		"",
	}
	if len(names) == 0 {
		lines = append(lines, dimStyle.Render("  (none yet — press [a] to add one)"))
	} else {
		for i, n := range names {
			members := m.cfg.Profiles[n]
			summary := memberSummary(members)
			def := ""
			if n == m.cfg.DefaultProfile {
				def = " (default)"
			}
			row := fmt.Sprintf("%-18s %s%s", n, dimStyle.Render(summary), dimStyle.Render(def))
			if i == s.listFocus {
				row = "→ " + row
			} else {
				row = "  " + row
			}
			lines = append(lines, row)
		}
	}
	lines = append(lines,
		"",
		"[a] add  [e] edit  [x] delete",
		"[n] next step  [←] back  [esc] cancel",
	)
	return frame(m, lines)
}

// memberSummary returns a short bracket-enclosed list of member names,
// truncated with "…" after 3 members.
func memberSummary(members []string) string {
	if len(members) == 0 {
		return "[empty]"
	}
	shown := members
	extra := 0
	if len(members) > 3 {
		shown = members[:3]
		extra = len(members) - 3
	}
	s := "[" + strings.Join(shown, ", ")
	if extra > 0 {
		s += fmt.Sprintf(", +%d", extra)
	}
	return s + "]"
}

// ---- editor view ----

func (s *profilesStep) viewEditor(m *Model) string {
	title := "Add profile"
	if s.editOrigName != "" {
		title = "Edit profile: " + s.editOrigName
	}
	lines := []string{
		titleStyle.Render(" " + title + " "),
		"",
		s.nameFld.render(s.editFocus == 0),
		"",
		"  Client members  (space to toggle, shift+↑/↓ to reorder)",
	}
	if len(s.clients) == 0 {
		lines = append(lines, dimStyle.Render("  (no clients declared — go back and add some first)"))
	} else {
		for i, row := range s.clients {
			focused := s.editFocus == i+1
			check := "[ ]"
			if row.checked {
				check = "[✓]"
			}
			line := fmt.Sprintf("  %s %s", check, row.name)
			if focused {
				line = "→ " + check + " " + row.name
			} else {
				line = "  " + check + " " + row.name
			}
			lines = append(lines, line)
		}
	}
	if s.editErr != "" {
		lines = append(lines, "", errStyle.Render(s.editErr))
	}
	lines = append(lines,
		"",
		"[tab]/[↓]  next    [shift+tab]/[↑]  prev",
		"[space]  toggle member   [shift+↑/↓]  reorder row",
		"[enter]  commit          [esc]  cancel",
	)
	return frame(m, lines)
}

// ---- update dispatch ----

func (s *profilesStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	// Bracketed paste: only meaningful in editor mode with focus on the
	// name field. Anywhere else the paste has no target and is dropped.
	if p, ok := msg.(tea.PasteMsg); ok {
		if s.mode == profilesModeEditor && s.editFocus == 0 {
			s.editErr = ""
			return s.nameFld.update(p)
		}
		return nil
	}
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return nil
	}
	if s.mode == profilesModeEditor {
		return s.updateEditor(m, k)
	}
	return s.updateList(m, k)
}

func (s *profilesStep) updateList(m *Model, k tea.KeyMsg) tea.Cmd {
	names := sortedProfileNames(m.cfg.Profiles)
	switch shortcut(k) {
	case "up", "k":
		if n := len(names); n > 0 {
			s.listFocus = (s.listFocus - 1 + n) % n
		}
	case "down", "j":
		if n := len(names); n > 0 {
			s.listFocus = (s.listFocus + 1) % n
		}
	case "a":
		if len(m.cfg.Clients) == 0 {
			// Blocked: no clients to add to a profile.
			return nil
		}
		s.openEditorAdd(m)
	case "e":
		if s.listFocus >= 0 && s.listFocus < len(names) {
			s.openEditorEdit(m, names[s.listFocus])
		}
	case "x":
		if s.listFocus >= 0 && s.listFocus < len(names) {
			s.deleteProfile(m, names[s.listFocus])
		}
	case "n":
		if idx := m.stepIndex("defaultProfile"); idx >= 0 {
			m.current = idx
		}
	case "left":
		if idx := m.stepIndex("clients"); idx >= 0 {
			m.current = idx
		}
	case "esc":
		return cancelCmd
	}
	return nil
}

func (s *profilesStep) updateEditor(m *Model, k tea.KeyMsg) tea.Cmd {
	total := 1 + len(s.clients) // name field + client rows
	switch shortcut(k) {
	case "tab", "down":
		s.editFocus = (s.editFocus + 1) % total
		return nil
	case "shift+tab", "up":
		s.editFocus = (s.editFocus - 1 + total) % total
		return nil
	case "shift+up":
		// Reorder: move focused client row one position up.
		if ci := s.editFocus - 1; ci > 0 {
			s.clients[ci], s.clients[ci-1] = s.clients[ci-1], s.clients[ci]
			s.editFocus--
		}
		return nil
	case "shift+down":
		// Reorder: move focused client row one position down.
		if ci := s.editFocus - 1; ci >= 0 && ci < len(s.clients)-1 {
			s.clients[ci], s.clients[ci+1] = s.clients[ci+1], s.clients[ci]
			s.editFocus++
		}
		return nil
	case "space":
		// Toggle checkbox on focused client row.
		if ci := s.editFocus - 1; ci >= 0 && ci < len(s.clients) {
			s.clients[ci].checked = !s.clients[ci].checked
		}
		return nil
	case "esc":
		s.mode = profilesModeList
		return nil
	case "enter":
		if err := s.commitEdit(m); err != nil {
			s.editErr = err.Error()
			return nil
		}
		s.mode = profilesModeList
		return nil
	}
	// Route typing to the name field only.
	if s.editFocus == 0 {
		s.editErr = ""
		return s.nameFld.update(k)
	}
	return nil
}

// ---- editor open/commit ----

func (s *profilesStep) openEditorAdd(m *Model) {
	s.editOrigName = ""
	s.nameFld = newTextField("Profile name:", "")
	_ = s.nameFld.input.Focus()
	s.editFocus = 0
	s.editErr = ""
	s.clients = nil
	for _, name := range sortedClientNames(m.cfg.Clients) {
		s.clients = append(s.clients, profileClientRow{name: name})
	}
	s.mode = profilesModeEditor
}

func (s *profilesStep) openEditorEdit(m *Model, profileName string) {
	s.editOrigName = profileName
	s.nameFld = newTextField("Profile name:", profileName)
	_ = s.nameFld.input.Focus()
	s.editFocus = 0
	s.editErr = ""

	members := m.cfg.Profiles[profileName]
	memberSet := map[string]bool{}
	s.clients = nil

	// Members first (in profile order), skipping any that no longer exist.
	for _, name := range members {
		if _, ok := m.cfg.Clients[name]; ok {
			s.clients = append(s.clients, profileClientRow{name: name, checked: true})
			memberSet[name] = true
		}
	}
	// Remaining clients in sorted order (unchecked).
	for _, name := range sortedClientNames(m.cfg.Clients) {
		if !memberSet[name] {
			s.clients = append(s.clients, profileClientRow{name: name, checked: false})
		}
	}
	s.mode = profilesModeEditor
}

func (s *profilesStep) commitEdit(m *Model) error {
	name := strings.TrimSpace(s.nameFld.input.Value())
	if name == "" {
		return fmt.Errorf("profile name is required")
	}
	if !clientNameRe.MatchString(name) {
		return fmt.Errorf("profile name %q: only [a-z0-9-], must start with [a-z0-9]", name)
	}
	if _, exists := m.cfg.Profiles[name]; exists && name != s.editOrigName {
		return fmt.Errorf("profile name %q already exists", name)
	}

	members := make([]string, 0, len(s.clients))
	for _, row := range s.clients {
		if row.checked {
			members = append(members, row.name)
		}
	}

	if m.cfg.Profiles == nil {
		m.cfg.Profiles = map[string][]string{}
	}
	if s.editOrigName != "" && s.editOrigName != name {
		delete(m.cfg.Profiles, s.editOrigName)
		if m.cfg.DefaultProfile == s.editOrigName {
			m.cfg.DefaultProfile = name
		}
	}
	m.cfg.Profiles[name] = members
	return nil
}

func (s *profilesStep) deleteProfile(m *Model, profileName string) {
	delete(m.cfg.Profiles, profileName)
	if m.cfg.DefaultProfile == profileName {
		remaining := sortedProfileNames(m.cfg.Profiles)
		if len(remaining) > 0 {
			m.cfg.DefaultProfile = remaining[0]
		} else {
			m.cfg.DefaultProfile = ""
		}
	}
	remaining := len(m.cfg.Profiles)
	if remaining > 0 && s.listFocus >= remaining {
		s.listFocus = remaining - 1
	}
}

// sortedProfileNames returns profile map keys in a stable alphabetical order.
func sortedProfileNames(ps map[string][]string) []string {
	names := make([]string, 0, len(ps))
	for n := range ps {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
