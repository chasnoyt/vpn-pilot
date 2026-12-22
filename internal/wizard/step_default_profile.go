package wizard

import (
	"fmt"

	tea "charm.land/bubbletea/v2"
)

// defaultProfileStep lets the user pick which profile the watchdog loads at
// startup. When no profiles are declared the step is a pass-through: any key
// that would commit just advances to the supervisor step.
type defaultProfileStep struct {
	focus  int
	primed bool
}

func (s *defaultProfileStep) Name() string { return "defaultProfile" }

func (s *defaultProfileStep) ensurePrimed(m *Model) {
	if s.primed {
		return
	}
	names := sortedProfileNames(m.cfg.Profiles)
	for i, n := range names {
		if n == m.cfg.DefaultProfile {
			s.focus = i
			break
		}
	}
	s.primed = true
}

func (s *defaultProfileStep) View(m *Model) string {
	s.ensurePrimed(m)
	names := sortedProfileNames(m.cfg.Profiles)
	if s.focus >= len(names) && len(names) > 0 {
		s.focus = 0
	}
	lines := []string{
		titleStyle.Render(" Default profile "),
		"",
		"The supervisor starts this profile automatically. sing-box still starts",
		"even when some user-run clients are down; the TUI will show the action.",
		"",
	}
	if len(names) == 0 {
		lines = append(lines, dimStyle.Render("  (no profiles declared — press [enter] to continue)"))
	} else {
		for i, n := range names {
			marker := "  "
			if i == s.focus {
				marker = "→ "
			}
			lines = append(lines, fmt.Sprintf("%s%s", marker, n))
		}
	}
	lines = append(lines,
		"",
		"[enter]  select + next step    [←]  back    [esc]  cancel",
	)
	return frame(m, lines)
}

func (s *defaultProfileStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	s.ensurePrimed(m)
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return nil
	}
	names := sortedProfileNames(m.cfg.Profiles)
	switch shortcut(k) {
	case "up", "k":
		if n := len(names); n > 0 {
			s.focus = (s.focus - 1 + n) % n
		}
	case "down", "j":
		if n := len(names); n > 0 {
			s.focus = (s.focus + 1) % n
		}
	case "enter", "n":
		if s.focus >= 0 && s.focus < len(names) {
			m.cfg.DefaultProfile = names[s.focus]
		}
		if idx := m.stepIndex("routing"); idx >= 0 {
			m.current = idx
		}
	case "left":
		if idx := m.stepIndex("profiles"); idx >= 0 {
			m.current = idx
		}
	case "esc":
		return cancelCmd
	}
	return nil
}
