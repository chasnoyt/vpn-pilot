package ui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/routingmaster"
	"singbox-watchdog/internal/wizard"
)

// The supervisor reads commands on its main loop, which a sing-box restart
// holds for many seconds. These tests hold the queue full, as it is then.

func fullCommandQueue() chan events.Command {
	ch := make(chan events.Command, 1)
	ch <- events.CmdRunDoctor{}
	return ch
}

func updateModel(t *testing.T, m model, msg tea.Msg) (model, tea.Cmd) {
	t.Helper()
	next, cmd := m.Update(msg)
	return next.(model), cmd
}

// cmdQuits reports whether cmd, or a command batched in it, quits the program.
func cmdQuits(cmd tea.Cmd) bool {
	if cmd == nil {
		return false
	}
	switch msg := cmd().(type) {
	case tea.QuitMsg:
		return true
	case tea.BatchMsg:
		for _, c := range msg {
			if cmdQuits(c) {
				return true
			}
		}
	}
	return false
}

func warned(m model, part string) bool {
	for _, l := range m.logs {
		if l.Level == events.LvlWarn && strings.Contains(l.Msg, part) {
			return true
		}
	}
	return false
}

// "Save and restart" locks the TUI on the shutdown screen, where [q] is ignored
// too. If the shutdown request cannot be queued, the TUI has to quit by itself.
func TestWizardRestartQuitsWhenTheCommandQueueIsFull(t *testing.T) {
	m := modelWithWizardDeps(t, fullCommandQueue())
	m.wizard = wizard.New(m.cfg.Clone(), m.cfgPath)
	m, cmd := updateModel(t, m, wizard.DoneMsg{Saved: true, RestartRequested: true})
	if !m.exiting {
		t.Fatal("the wizard's restart must put the TUI into the exiting state")
	}
	if !cmdQuits(cmd) {
		t.Fatal("the shutdown request was lost and the TUI did not quit: the user is locked on the shutdown screen")
	}
}

// First start waits for this very command; losing it left the init screen up
// with nothing behind it.
func TestFirstStartQuitsWhenTheCommandQueueIsFull(t *testing.T) {
	m := modelWithWizardDeps(t, fullCommandQueue())
	_, cmd := updateModel(t, m, firstStartDoneMsg{SelectedClients: []string{"karing"}})
	if !cmdQuits(cmd) {
		t.Fatal("the first-start answer was lost and the TUI did not quit")
	}
}

// A key press the supervisor never received must say so.
func TestRefusedCommandsAreLogged(t *testing.T) {
	for key, want := range map[string]string{
		"o": "restart sing-box",
		"d": "config checks",
	} {
		m := newModelWithClients(10, "p", rowsFixture(), fullCommandQueue())
		m.state = events.Running
		m, _ = updateModel(t, m, keyMsgFor(key))
		if !warned(m, want) {
			t.Errorf("[%s] was refused without a warning naming %q; logs: %+v", key, want, m.logs)
		}
	}
}

// The profile popup stays open when the switch was refused, so Enter repeats it.
func TestProfilePopupStaysOpenWhenTheSwitchIsRefused(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), fullCommandQueue())
	names := make([]string, 0, len(m.profileClients))
	for name := range m.profileClients {
		names = append(names, name)
	}
	m.popup = newProfilePopup(names, m.activeProfile)
	for i := 0; i < len(names) && m.popup.current() == m.activeProfile; i++ {
		m, _ = updateModel(t, m, keyMsgFor("down"))
	}
	if m.popup.current() == m.activeProfile {
		t.Fatalf("fixture has no other profile to pick: %v", names)
	}
	m, _ = updateModel(t, m, keyMsgFor("enter"))
	if m.popup == nil {
		t.Error("the popup closed although the switch was not queued")
	}
	if !warned(m, "switch to profile") {
		t.Errorf("the refused switch was not logged: %+v", m.logs)
	}
}

// A saved policy is on disk and in the TUI; if the reload request is refused the
// runtime keeps the old one. The request repeats until the supervisor takes it,
// and carries the config current at that moment.
func TestSavedPolicyIsAppliedOnceTheQueueHasRoom(t *testing.T) {
	ch := fullCommandQueue()
	m := modelWithWizardDeps(t, ch)
	m, cmd := updateModel(t, m, routingmaster.DoneMsg{Saved: true})
	if !warned(m, "not applied yet") {
		t.Errorf("the refused reload was not logged: %+v", m.logs)
	}
	if cmd == nil {
		t.Fatal("the refused reload is not going to be repeated")
	}
	m, _ = updateModel(t, m, reloadRetryMsg{}) // still full
	<-ch
	m.cfg.DefaultProfile = "edited-meanwhile"
	m, _ = updateModel(t, m, reloadRetryMsg{})
	select {
	case got := <-ch:
		reload, ok := got.(events.CmdReloadProfile)
		if !ok || reload.Config == nil || reload.Config.DefaultProfile != "edited-meanwhile" {
			t.Fatalf("queued %#v, want a reload with the current config", got)
		}
	default:
		t.Fatal("the reload was not repeated once the queue had room")
	}
	_, _ = updateModel(t, m, reloadRetryMsg{}) // a leftover tick
	if len(ch) != 0 {
		t.Fatal("an applied reload was requested again")
	}
}
