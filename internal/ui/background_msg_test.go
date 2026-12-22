package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/wizard"
)

// A System-proxy action that finishes while another screen owns the keyboard
// must still be logged and must still trigger the immediate transparency
// re-read. The editor branches used to carry their own copy of the
// background-message list, and sysProxyActionMsg was only on the dashboard's.
func TestSysProxyActionMsg_HandledOnEveryScreen(t *testing.T) {
	screens := map[string]func(t *testing.T) model{
		"dashboard": func(t *testing.T) model {
			return newModelWithClients(10, "", nil, make(chan events.Command, 4))
		},
		"first-start": func(t *testing.T) model {
			m := newModelWithClients(10, "", nil, make(chan events.Command, 4))
			m.firstStart = newFirstStartModel()
			return m
		},
		"wizard": func(t *testing.T) model {
			m := modelWithWizardDeps(t, make(chan events.Command, 4))
			m.wizard = wizard.New(m.cfg.Clone(), m.cfgPath)
			return m
		},
	}
	for name, mk := range screens {
		t.Run(name, func(t *testing.T) {
			m := mk(t)
			next, cmd := m.Update(sysProxyActionMsg{action: "disable", at: time.Now()})
			nm := next.(model)
			if cmd == nil {
				t.Fatal("expected an immediate transparency refresh command")
			}
			if !nm.transparencyBusy {
				t.Fatal("transparencyBusy should be set while the refresh is in flight")
			}
			found := false
			for _, l := range nm.logs {
				if strings.Contains(l.Msg, "proxy turned off") {
					found = true
				}
			}
			if !found {
				t.Fatalf("action result missing from the log (%d entries)", len(nm.logs))
			}
		})
	}
}
