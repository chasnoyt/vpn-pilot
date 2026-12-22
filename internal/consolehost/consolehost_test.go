package consolehost

import "testing"

func TestInWindowsTerminal_InheritedSessionInConhostIsNotWT(t *testing.T) {
	cases := []struct {
		name string
		wt   string
		kind Kind
		want bool
	}{
		// 2026-11-17: Start-Process from a WT shell opened a conhost window
		// that still carried WT_SESSION.
		{"inherited WT_SESSION in a conhost window", "wt-id", ClassicWindow, false},
		{"WT tab (ConPTY)", "wt-id", PseudoConsole, true},
		{"probe failed keeps trusting WT_SESSION", "wt-id", Unknown, true},
		{"plain conhost", "", ClassicWindow, false},
		{"no WT_SESSION anywhere", "", Unknown, false},
	}
	for _, tc := range cases {
		if got := InWindowsTerminal(tc.wt, tc.kind); got != tc.want {
			t.Errorf("%s: InWindowsTerminal = %v, want %v", tc.name, got, tc.want)
		}
	}
}
