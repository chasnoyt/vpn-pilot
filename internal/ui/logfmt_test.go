package ui

import (
	"strings"
	"testing"
)

func TestStripLeadingTime_SingboxStyle(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"2026-04-22 15:04:10 INFO started", "INFO started"},
		{"2026/04/22 15:04:10.123 INFO started", "INFO started"},
		{"2026-04-22T15:04:10Z tunnel up", "tunnel up"},
		{"2026-04-22T15:04:10.123+03:00 tunnel up", "tunnel up"},
		{"2026-04-22 15:04:10 +0300 INFO started", "INFO started"},
		{"+0300 2026-04-20 21:34:02 INFO network: updated", "INFO network: updated"},
		{"+03:00 2026-04-20 21:34:02 INFO msg", "INFO msg"},
		{"  2026-04-22 15:04:10  msg", "msg"},
		{"15:04:10 short-prefix", "short-prefix"},
		{"15:04:10.123 short-prefix", "short-prefix"},
		{"no leading time here", "no leading time here"},
		{"installed at 2026-04-22 15:04:10 succeeded", "installed at 2026-04-22 15:04:10 succeeded"},
		{"", ""},
	}
	for _, tc := range cases {
		if got := stripLeadingTime(tc.in); got != tc.want {
			t.Errorf("stripLeadingTime(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestTruncateMiddle(t *testing.T) {
	cases := []struct {
		in    string
		width int
		want  string
	}{
		{"short", 10, "short     "},
		{"", 4, "    "},
		{"abcdefghij", 10, "abcdefghij"},
	}
	for _, tc := range cases {
		got := truncateMiddle(tc.in, tc.width)
		if got != tc.want {
			t.Errorf("truncateMiddle(%q, %d) = %q, want %q", tc.in, tc.width, got, tc.want)
		}
	}
	// Truncation path: long string must shrink and gain an ellipsis.
	long := truncateMiddle("aaaaaaaaaaaaaaaaaa", 8)
	if !strings.Contains(long, "…") {
		t.Errorf("truncateMiddle should insert ellipsis, got %q", long)
	}
}

func TestShortLevelSource(t *testing.T) {
	if len(shortLevel(0)) != 5 {
		t.Errorf("shortLevel should be 5ch wide, got %q", shortLevel(0))
	}
	if len(shortSource(0)) != 8 {
		t.Errorf("shortSource should be 8ch wide, got %q", shortSource(0))
	}
}
