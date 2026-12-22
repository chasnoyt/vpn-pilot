//go:build windows

package consolehost

import "testing"

func TestClassify_MeasuredWindowClasses(t *testing.T) {
	cases := []struct {
		class   string
		visible bool
		want    Kind
	}{
		{"ConsoleWindowClass", true, ClassicWindow},
		{"ConsoleWindowClass", false, Unknown}, // hidden conhost: nobody sees it
		{"PseudoConsoleWindow", false, PseudoConsole},
		{"", false, Unknown},
	}
	for _, tc := range cases {
		if got := classify(tc.class, tc.visible); got != tc.want {
			t.Errorf("classify(%q, %v) = %v, want %v", tc.class, tc.visible, got, tc.want)
		}
	}
}

// Consolas ships with every Windows since Vista and lacks the 1/8 block ramp
// apart from the half and full block (GDI probe, 2026-11-17).
func TestMissingGlyphs_ConsolasLacksEighthBlocks(t *testing.T) {
	missing, ok := MissingGlyphs("Consolas", "▁▂▃▄▅▆▇█░▒▓")
	if !ok {
		t.Skip("Consolas not installed or GDI unavailable")
	}
	if got, want := string(missing), "▁▂▃▅▆▇"; got != want {
		t.Errorf("Consolas missing = %q, want %q", got, want)
	}
}

func TestMissingGlyphs_UnknownFaceIsNotTrusted(t *testing.T) {
	if _, ok := MissingGlyphs("No Such Console Font 7f3a", "▁"); ok {
		t.Error("substituted face must not be trusted")
	}
	if _, ok := MissingGlyphs("", "▁"); ok {
		t.Error("empty face must not be trusted")
	}
}
