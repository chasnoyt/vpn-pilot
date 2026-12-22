package ui

import (
	"testing"

	"singbox-watchdog/internal/config"
)

func TestClientColor_ResolvesNamedPalette(t *testing.T) {
	for _, name := range []string{
		config.ClientColorBlack,
		config.ClientColorRed,
		config.ClientColorGreen,
		config.ClientColorYellow,
		config.ClientColorBlue,
		config.ClientColorMagenta,
		config.ClientColorCyan,
		config.ClientColorWhite,
		config.ClientColorBrightBlack,
		config.ClientColorBrightRed,
		config.ClientColorBrightGreen,
		config.ClientColorBrightYellow,
		config.ClientColorBrightBlue,
		config.ClientColorBrightMagenta,
		config.ClientColorBrightCyan,
		config.ClientColorBrightWhite,
	} {
		if _, ok := clientColor(name); !ok {
			t.Fatalf("clientColor(%q) should resolve", name)
		}
	}
}

func TestClientColor_UnknownFallsBack(t *testing.T) {
	if _, ok := clientColor(""); ok {
		t.Fatal("empty color should fall back to default client style")
	}
	if _, ok := clientColor("ultraviolet"); ok {
		t.Fatal("unknown color should fall back to default client style")
	}
}

func TestClientBorderColor_EmptyUsesStableNameFallback(t *testing.T) {
	a := clientBorderColor("", "ov-work")
	b := clientBorderColor("", "ov-work")
	c := clientBorderColor("", "karing-sg")
	if a != b {
		t.Fatal("fallback border color should be stable for the same client name")
	}
	if a == c {
		t.Fatal("fallback border color should vary across client names in normal cases")
	}
}

func TestClientBorderColor_ConfiguredColorWins(t *testing.T) {
	want, _ := clientColor(config.ClientColorBlue)
	got := clientBorderColor(config.ClientColorBlue, "ov-work")
	if got != want {
		t.Fatal("configured color should be used as the client block border")
	}
}
