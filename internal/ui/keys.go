package ui

import (
	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/keyinput"
)

type intent int

const (
	intentNone intent = iota
	intentQuit
	intentRestart
	intentClear
	intentFocusUp
	intentFocusDown
	intentRestartFocused
	intentProfilePopup
	intentPopupSelect
	intentPopupDismiss
	intentRunDoctor
	intentOpenWizard
	intentOpenRoutingMaster
	intentOpenSplitTunnel
	intentScrollUp
	intentScrollDown
	intentLogScrollUp
	intentLogScrollDown
	intentTabDashboard
	intentTabRouting
	intentTabConflicts
	intentTabControl
	intentTabConnections
	intentTabLenses
	intentTabSysProxy
	intentTabPrev
	intentTabNext
	intentTraceFocus
	intentFlowEnter
	intentToggleExpand
	intentFlowBack
	intentPerfToggle
	intentRefreshDiscovery
	intentHelp
	intentActionsFocus
)

// keyIntent maps a keystroke to an intent, with a separate mapping when a
// popup is open so navigation keys steer the popup instead of the main view.
func keyIntent(msg tea.KeyMsg, popupOpen bool) intent {
	s := shortcut(msg)
	if popupOpen {
		switch s {
		case "up", "k":
			return intentFocusUp
		case "down", "j":
			return intentFocusDown
		case "enter":
			return intentPopupSelect
		case "esc", "p", "?":
			return intentPopupDismiss
		case "ctrl+c":
			return intentQuit
		}
		return intentNone
	}
	switch s {
	case "q", "ctrl+c":
		return intentQuit
	case "r", "m":
		return intentOpenRoutingMaster
	case "o":
		return intentRestart
	case "c":
		return intentClear
	case "n":
		return intentRestartFocused
	case "p":
		return intentProfilePopup
	case "d":
		return intentRunDoctor
	case "w":
		return intentOpenWizard
	case "e":
		return intentOpenSplitTunnel
	case "t":
		return intentTraceFocus
	case "?":
		return intentHelp
	case "a":
		return intentActionsFocus
	case "f12":
		return intentPerfToggle
	case "ctrl+s":
		return intentRefreshDiscovery
	case "enter":
		return intentFlowEnter
	case " ", "space":
		return intentToggleExpand
	case "b", "backspace":
		return intentFlowBack
	case "1":
		return intentTabDashboard
	case "2":
		return intentTabRouting
	case "3":
		return intentTabConflicts
	case "4":
		return intentTabControl
	case "5":
		return intentTabConnections
	case "6":
		return intentTabLenses
	case "7":
		return intentTabSysProxy
	case "[":
		return intentTabPrev
	case "]":
		return intentTabNext
	case "up", "left", "shift+tab", "k", "h":
		return intentFocusUp
	case "down", "right", "tab", "j", "l":
		return intentFocusDown
	case "pgup":
		return intentScrollUp
	case "pgdown", "pgdn":
		return intentScrollDown
	case "ctrl+pgup":
		return intentLogScrollUp
	case "ctrl+pgdown", "ctrl+pgdn":
		return intentLogScrollDown
	}
	return intentNone
}

func shortcut(msg tea.KeyMsg) string {
	return keyinput.NormalizeShortcut(msg.String())
}
