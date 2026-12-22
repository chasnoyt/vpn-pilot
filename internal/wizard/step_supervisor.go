package wizard

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
)

// supervisorStep edits cfg.Supervisor — the restart policy for sing-box.
// All fields are pre-filled from the current config so pressing [enter]
// immediately accepts the existing values (skip=defaults semantics).
type supervisorStep struct {
	fields   [3]textField // 0=shutdown_timeout, 1=max_restarts, 2=restart_window
	fieldIdx int
	err      string
	primed   bool
}

func (s *supervisorStep) Name() string { return "supervisor" }

func (s *supervisorStep) ensurePrimed(m *Model) {
	if s.primed {
		return
	}
	s.fields[0] = newTextField("shutdown_timeout:", m.cfg.Supervisor.ShutdownTimeout.String())
	s.fields[1] = newTextField("max_restarts:", strconv.Itoa(m.cfg.Supervisor.MaxRestarts))
	s.fields[2] = newTextField("restart_window:", m.cfg.Supervisor.RestartWindow.String())
	_ = s.fields[s.fieldIdx].input.Focus()
	s.primed = true
}

func (s *supervisorStep) View(m *Model) string {
	s.ensurePrimed(m)
	lines := []string{
		titleStyle.Render(" Supervisor "),
		"",
		"Restart policy for sing-box. Edit if needed, or press [enter] to keep defaults.",
		"",
		s.fields[0].render(s.fieldIdx == 0),
		s.fields[1].render(s.fieldIdx == 1),
		s.fields[2].render(s.fieldIdx == 2),
	}
	if s.err != "" {
		lines = append(lines, "", errStyle.Render(s.err))
	}
	lines = append(lines,
		"",
		"[tab]/[↓]   next field    [shift+tab]/[↑]   prev field",
		"[enter]     commit + next step",
		"[←]         back           [esc]   cancel",
	)
	return frame(m, lines)
}

func (s *supervisorStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	s.ensurePrimed(m)
	// Bracketed paste: all three supervisor fields are text inputs, route
	// directly to the focused one.
	if p, ok := msg.(tea.PasteMsg); ok {
		s.err = ""
		return s.fields[s.fieldIdx].update(p)
	}
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return nil
	}
	switch shortcut(k) {
	case "tab", "down":
		s.fields[s.fieldIdx].input.Blur()
		s.fieldIdx = (s.fieldIdx + 1) % len(s.fields)
		s.err = ""
		return s.fields[s.fieldIdx].input.Focus()
	case "shift+tab", "up":
		s.fields[s.fieldIdx].input.Blur()
		s.fieldIdx = (s.fieldIdx - 1 + len(s.fields)) % len(s.fields)
		s.err = ""
		return s.fields[s.fieldIdx].input.Focus()
	case "left":
		if s.fields[s.fieldIdx].input.Position() == 0 {
			if idx := m.stepIndex("routing"); idx >= 0 {
				m.current = idx
			}
			return nil
		}
		return s.fields[s.fieldIdx].update(msg)
	case "esc":
		return cancelCmd
	case "enter":
		if err := s.commit(m); err != nil {
			s.err = err.Error()
			return nil
		}
		s.err = ""
		if idx := m.stepIndex("review"); idx >= 0 {
			m.current = idx
		}
		return nil
	}
	s.err = ""
	return s.fields[s.fieldIdx].update(msg)
}

func (s *supervisorStep) commit(m *Model) error {
	shutdownTO, err := time.ParseDuration(strings.TrimSpace(s.fields[0].input.Value()))
	if err != nil {
		return fmt.Errorf("shutdown_timeout: %v", err)
	}
	maxRestarts, err := strconv.Atoi(strings.TrimSpace(s.fields[1].input.Value()))
	if err != nil || maxRestarts < 0 {
		return fmt.Errorf("max_restarts: must be a non-negative integer")
	}
	restartWindow, err := time.ParseDuration(strings.TrimSpace(s.fields[2].input.Value()))
	if err != nil {
		return fmt.Errorf("restart_window: %v", err)
	}
	m.cfg.Supervisor.ShutdownTimeout = shutdownTO
	m.cfg.Supervisor.MaxRestarts = maxRestarts
	m.cfg.Supervisor.RestartWindow = restartWindow
	return nil
}
