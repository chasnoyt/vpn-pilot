package ui

import (
	"fmt"
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/events"
)

// The supervisor takes commands on its main loop, and a sing-box restart holds
// that loop for many seconds. The queue between them is short on purpose — a key
// mashed meanwhile must not line up a dozen restarts — so any send can be
// refused, and the TUI must neither block on it nor pretend it went through.

// sendCommand offers cmd to the supervisor. A refusal is logged under what: the
// key press would otherwise vanish without a trace.
func (m *model) sendCommand(cmd events.Command, what string) bool {
	select {
	case m.cmds <- cmd:
		return true
	default:
	}
	m.appendLog(events.LogEntry{
		At:     time.Now(),
		Level:  events.LvlWarn,
		Source: events.SrcUI,
		Msg:    what + " not started: the supervisor is still busy with earlier commands — try again in a few seconds",
	})
	return false
}

// requestShutdown puts up the shutdown screen and asks the supervisor to stop.
// From then on [q] is ignored, so when the request is refused the TUI quits by
// itself, which ends the run the same way.
func (m model) requestShutdown() (model, tea.Cmd) {
	if m.exiting {
		return m, nil
	}
	m.exiting = true
	m.startupPhase = loaderPhaseShutdown
	m.spinnerActive = true
	select {
	case m.cmds <- events.CmdShutdown{}:
		return m, m.singboxSpinner.Tick
	default:
		return m, tea.Quit
	}
}

const reloadRetryInterval = 2 * time.Second

// reloadRetryMsg repeats a reload request the supervisor had no room for.
type reloadRetryMsg struct{}

// requestReload asks the supervisor to run m.cfg, which is already on disk. A
// refused request is repeated with whatever config is current by then: a saved
// edit must not wait for the next save to take effect.
func (m *model) requestReload() tea.Cmd {
	select {
	case m.cmds <- events.CmdReloadProfile{Config: m.cfg.Clone()}:
		m.reloadPending = false
		m.startupPhase = loaderPhaseStartup
		wasActive := m.spinnerActive
		m.spinnerActive = true
		if wasActive {
			return nil
		}
		return m.singboxSpinner.Tick
	default:
	}
	if !m.reloadPending {
		m.reloadPending = true
		m.appendLog(events.LogEntry{
			At:     time.Now(),
			Level:  events.LvlWarn,
			Source: events.SrcUI,
			Msg: fmt.Sprintf("saved config is not applied yet: the supervisor is still busy with earlier commands — retrying every %s",
				reloadRetryInterval),
		})
	}
	return tea.Tick(reloadRetryInterval, func(time.Time) tea.Msg { return reloadRetryMsg{} })
}

func (m *model) retryReload() tea.Cmd {
	if !m.reloadPending || m.exiting || m.cfg == nil {
		return nil
	}
	return m.requestReload()
}
