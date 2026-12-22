package wizard

import (
	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/keyinput"
)

func shortcut(msg tea.KeyMsg) string {
	return keyinput.NormalizeShortcut(msg.String())
}
