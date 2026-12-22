package wizard

import (
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/doctor"
	"singbox-watchdog/internal/routediag"
)

const reviewYAMLMaxLines = 50

// reviewStep renders the final config as a YAML preview, runs doctor against
// the live system for a pre-save routing/Client check, and exposes
// save/back/cancel.
type reviewStep struct{}

func (s *reviewStep) Name() string { return "review" }

func (s *reviewStep) View(m *Model) string {
	lines := []string{titleStyle.Render(" Review & Save "), ""}
	lines = append(lines,
		reviewTopologyLine(m),
		dimStyle.Render("Summary first, raw config preview below. Save writes config.yaml; supervisor applies it after restart."),
		"",
	)

	// Doctor findings come first — most actionable info before the YAML wall.
	findings := doctor.Run(m.cfg, s.doctorSys(m), m.cfg.DefaultProfile)
	if len(findings) > 0 {
		lines = append(lines, "── doctor ───────────────────────────────")
		for _, f := range findings {
			var lvl string
			switch f.Level {
			case doctor.LevelError:
				lvl = errStyle.Render("ERROR")
			case doctor.LevelWarn:
				lvl = warnStyle.Render("WARN ")
			default:
				lvl = dimStyle.Render("INFO ")
			}
			prefix := ""
			if f.Client != "" {
				prefix = fmt.Sprintf("[%s] ", f.Client)
			}
			lines = append(lines, fmt.Sprintf("  %s  %s%s", lvl, prefix, f.Message))
			if f.Suggestion != "" {
				lines = append(lines, "         "+dimStyle.Render(f.Suggestion))
			}
		}
		lines = append(lines, "")
	}

	lines = append(lines, "── config preview ───────────────────────")
	rendered, renderErr := Render(m.cfg)
	if renderErr != nil {
		lines = append(lines, errStyle.Render("render error: "+renderErr.Error()))
	} else {
		all := strings.Split(strings.TrimRight(string(rendered), "\n"), "\n")
		shown := all
		overflow := 0
		if len(all) > reviewYAMLMaxLines {
			overflow = len(all) - reviewYAMLMaxLines
			shown = all[:reviewYAMLMaxLines]
		}
		for _, l := range shown {
			lines = append(lines, "  "+l)
		}
		if overflow > 0 {
			lines = append(lines, dimStyle.Render(fmt.Sprintf("  … %d more lines", overflow)))
		}
	}

	if m.err != nil {
		lines = append(lines, "", errStyle.Render("Save failed: "+m.err.Error()))
	}
	lines = append(lines, "",
		"[s]   save to disk   [←] back   [esc] cancel",
	)
	return frame(m, lines)
}

func reviewTopologyLine(m *Model) string {
	tunnels, proxies := clientTypeCounts(m.cfg)
	mode := inferredMode(m.cfg)
	return fmt.Sprintf("mode=%s  clients=%d (%d tunnel, %d proxy)  profiles=%d  default=%s",
		mode, len(m.cfg.Clients), tunnels, proxies, len(m.cfg.Profiles), defaultProfileLabel(m.cfg.DefaultProfile))
}

func defaultProfileLabel(v string) string {
	if v == "" {
		return "(none)"
	}
	return v
}

func (s *reviewStep) Update(m *Model, msg tea.Msg) tea.Cmd {
	k, ok := msg.(tea.KeyMsg)
	if !ok {
		return nil
	}
	switch shortcut(k) {
	case "s":
		bp, err := Save(m.cfg, m.savePath)
		if err != nil {
			m.err = err
			return nil
		}
		m.err = nil
		m.backupPath = bp
		m.savedAt = time.Now()
		if idx := m.stepIndex("postSave"); idx >= 0 {
			m.current = idx
		}
		if m.firstRun {
			// Show postSave briefly, then auto-signal done to the host.
			return tea.Tick(1500*time.Millisecond, func(_ time.Time) tea.Msg {
				return DoneMsg{Saved: true}
			})
		}
	case "left", "backspace":
		if idx := m.stepIndex("supervisor"); idx >= 0 {
			m.current = idx
		}
	case "esc":
		return cancelCmd
	}
	return nil
}

// doctorSys builds a doctor.System from the wizard's System. Nil function
// fields are replaced with safe no-op stubs so doctor.Run never panics.
func (s *reviewStep) doctorSys(m *Model) doctor.System {
	sys := doctor.System{
		Adapters:       m.sys.Adapters,
		ListeningPorts: m.sys.ListeningPorts,
		ParseSingBox:   m.sys.ParseSingBox,
		FileExists:     m.sys.FileExists,
		RoleConflicts:  routediag.AnalyzeRoleConflicts,
	}
	if sys.Adapters == nil {
		sys.Adapters = func() []discover.Adapter { return nil }
	}
	if sys.ListeningPorts == nil {
		sys.ListeningPorts = func() []discover.Port { return nil }
	}
	if sys.ParseSingBox == nil {
		sys.ParseSingBox = func(string) (discover.SingBoxInfo, error) {
			return discover.SingBoxInfo{}, nil
		}
	}
	if sys.FileExists == nil {
		sys.FileExists = func(string) bool { return false }
	}
	return sys
}
