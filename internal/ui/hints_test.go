package ui

import (
	"strings"
	"testing"
)

func TestHintForField(t *testing.T) {
	if h, ok := hintForField("routes.default"); !ok || h.hotkey != "v" {
		t.Fatalf("routes.default: %#v ok=%v", h, ok)
	}
	// prefix match: clients.<name>.kind → "clients."
	if h, ok := hintForField("clients.karing.kind"); !ok || !strings.Contains(strings.ToUpper(h.fix), "TUN") {
		t.Fatalf("prefix match clients.* failed: %#v ok=%v", h, ok)
	}
	if _, ok := hintForField("nope.unknown"); ok {
		t.Fatal("unknown field must not resolve a hint")
	}
	if _, ok := hintForField(""); ok {
		t.Fatal("empty field must not resolve a hint")
	}
}

func TestSymptomFixSectionNonEmpty(t *testing.T) {
	sec := symptomFixSection()
	if sec.title != "Symptom → Fix" || len(sec.items) != len(runtimeHints()) {
		t.Fatalf("symptomFixSection mismatch: title=%q items=%d hints=%d", sec.title, len(sec.items), len(runtimeHints()))
	}
}
