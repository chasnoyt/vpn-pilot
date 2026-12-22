package ui

import (
	"testing"

	tea "charm.land/bubbletea/v2"
)

func keyMsgFor(s string) tea.KeyMsg {
	switch s {
	case "ctrl+c":
		return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
	case "ctrl+s":
		return tea.KeyPressMsg{Code: 's', Mod: tea.ModCtrl}
	case "up":
		return tea.KeyPressMsg{Code: tea.KeyUp}
	case "down":
		return tea.KeyPressMsg{Code: tea.KeyDown}
	case "enter":
		return tea.KeyPressMsg{Code: tea.KeyEnter}
	case "esc":
		return tea.KeyPressMsg{Code: tea.KeyEsc}
	case "":
		return tea.KeyPressMsg{}
	}
	// Single-rune printable: Code carries the rune, Text mirrors the input —
	// KeyPressMsg.String() returns Text verbatim for printable keys.
	runes := []rune(s)
	return tea.KeyPressMsg{Code: runes[0], Text: s}
}

func TestKeyIntent_MainMode(t *testing.T) {
	cases := []struct {
		key  string
		want intent
	}{
		{"q", intentQuit},
		{"й", intentQuit},
		{"ctrl+c", intentQuit},
		{"r", intentOpenRoutingMaster},
		{"к", intentOpenRoutingMaster},
		{"m", intentOpenRoutingMaster},
		{"ь", intentOpenRoutingMaster},
		{"o", intentRestart},
		{"щ", intentRestart},
		{"c", intentClear},
		{"с", intentClear},
		{"n", intentRestartFocused},
		{"т", intentRestartFocused},
		{"p", intentProfilePopup},
		{"з", intentProfilePopup},
		{"d", intentRunDoctor},
		{"в", intentRunDoctor},
		{"w", intentOpenWizard},
		{"ц", intentOpenWizard},
		{"t", intentTraceFocus},
		{"е", intentTraceFocus},
		{"f12", intentPerfToggle},
		{"ctrl+s", intentRefreshDiscovery},
		{"1", intentTabDashboard},
		{"2", intentTabRouting},
		{"3", intentTabConflicts},
		{"4", intentTabControl},
		{"5", intentTabConnections},
		{"[", intentTabPrev},
		{"]", intentTabNext},
		{"up", intentFocusUp},
		{"down", intentFocusDown},
		{"k", intentFocusUp},
		{"j", intentFocusDown},
		{"л", intentFocusUp},
		{"о", intentFocusDown},
		{"x", intentNone},
		{"", intentNone},
		{"Q", intentNone}, // case-sensitive
		{"esc", intentNone},
		{"enter", intentFlowEnter},
		{"b", intentFlowBack},
		{"и", intentFlowBack},
	}
	for _, tc := range cases {
		if got := keyIntent(keyMsgFor(tc.key), false); got != tc.want {
			t.Errorf("keyIntent(%q, popup=false) = %v, want %v", tc.key, got, tc.want)
		}
	}
}

func TestKeyIntent_PopupMode(t *testing.T) {
	cases := []struct {
		key  string
		want intent
	}{
		{"up", intentFocusUp},
		{"down", intentFocusDown},
		{"k", intentFocusUp},
		{"j", intentFocusDown},
		{"enter", intentPopupSelect},
		{"esc", intentPopupDismiss},
		{"p", intentPopupDismiss}, // p toggles popup closed when open
		{"з", intentPopupDismiss},
		{"ctrl+c", intentQuit},
		{"q", intentNone}, // in popup, q doesn't quit
		{"й", intentNone},
		{"r", intentNone},
		{"n", intentNone},
	}
	for _, tc := range cases {
		if got := keyIntent(keyMsgFor(tc.key), true); got != tc.want {
			t.Errorf("keyIntent(%q, popup=true) = %v, want %v", tc.key, got, tc.want)
		}
	}
}
