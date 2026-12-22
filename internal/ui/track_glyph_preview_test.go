package ui

import "testing"

func TestTrackGlyphPreviewRowStateControls(t *testing.T) {
	m := newTrackGlyphPreviewModel()
	m.focus = 1

	if got := m.railStates[1]; got != trackGlyphStateOff {
		t.Fatalf("initial focused row state = %v, want off", got)
	}

	m = updateTrackGlyphPreviewForTest(t, m, " ")
	if got := m.railStates[1]; got != trackGlyphStateOn {
		t.Fatalf("space state = %v, want on", got)
	}
	if got := m.railStates[0]; got != trackGlyphStateOn {
		t.Fatalf("unfocused row state = %v, want unchanged on", got)
	}

	m = updateTrackGlyphPreviewForTest(t, m, "d")
	if got := m.railStates[1]; got != trackGlyphStateDisabled {
		t.Fatalf("disabled state = %v, want disabled", got)
	}

	m = updateTrackGlyphPreviewForTest(t, m, "r")
	if got := m.railStates[1]; got != trackGlyphStateOff {
		t.Fatalf("reset state = %v, want off", got)
	}

	m = updateTrackGlyphPreviewForTest(t, m, "right")
	if got := m.railStates[1]; got != trackGlyphStateOn {
		t.Fatalf("right state = %v, want on", got)
	}
	m = updateTrackGlyphPreviewForTest(t, m, "right")
	if got := m.railStates[1]; got != trackGlyphStateDisabled {
		t.Fatalf("second right state = %v, want disabled", got)
	}
}

func TestTrackGlyphPreviewTabsKeepIndependentStates(t *testing.T) {
	m := newTrackGlyphPreviewModel()
	m.focus = 1
	m = updateTrackGlyphPreviewForTest(t, m, " ")

	m = updateTrackGlyphPreviewForTest(t, m, "]")
	if m.tab != trackGlyphTabRelatives {
		t.Fatalf("tab = %v, want relatives", m.tab)
	}
	if got := m.relatedStates[1]; got != trackGlyphStateOff {
		t.Fatalf("related focused state = %v, want independent off", got)
	}

	m = updateTrackGlyphPreviewForTest(t, m, " ")
	if got := m.relatedStates[1]; got != trackGlyphStateOn {
		t.Fatalf("related space state = %v, want on", got)
	}

	m = updateTrackGlyphPreviewForTest(t, m, "[")
	if m.tab != trackGlyphTabRails {
		t.Fatalf("tab = %v, want rails", m.tab)
	}
	if got := m.railStates[1]; got != trackGlyphStateOn {
		t.Fatalf("rail focused state = %v, want previous on", got)
	}

	m = updateTrackGlyphPreviewForTest(t, m, "3")
	if m.tab != trackGlyphTabProgress {
		t.Fatalf("tab = %v, want progress", m.tab)
	}
	m = updateTrackGlyphPreviewForTest(t, m, " ")
	m = updateTrackGlyphPreviewForTest(t, m, "1")
	if got := m.railStates[1]; got != trackGlyphStateOn {
		t.Fatalf("rail state after progress edit = %v, want unchanged on", got)
	}
	m = updateTrackGlyphPreviewForTest(t, m, "2")
	if got := m.relatedStates[1]; got != trackGlyphStateOn {
		t.Fatalf("related state after progress edit = %v, want unchanged on", got)
	}
}

func TestTrackGlyphPreviewProgressTabNavigationAndFocus(t *testing.T) {
	m := newTrackGlyphPreviewModel()
	m.focus = len(trackProgressRows()) + 10

	m = updateTrackGlyphPreviewForTest(t, m, "3")
	if m.tab != trackGlyphTabProgress {
		t.Fatalf("tab = %v, want progress", m.tab)
	}
	if want := len(trackProgressRows()) - 1; m.focus != want {
		t.Fatalf("progress focus = %d, want clamped %d", m.focus, want)
	}

	m = updateTrackGlyphPreviewForTest(t, m, "]")
	if m.tab != trackGlyphTabGuidance {
		t.Fatalf("tab = %v, want guidance", m.tab)
	}
	if m.focus != 0 {
		t.Fatalf("guidance focus = %d, want 0", m.focus)
	}

	m = updateTrackGlyphPreviewForTest(t, m, "]")
	if m.tab != trackGlyphTabRails {
		t.Fatalf("tab = %v, want rails", m.tab)
	}

	m = updateTrackGlyphPreviewForTest(t, m, "[")
	if m.tab != trackGlyphTabGuidance {
		t.Fatalf("tab = %v, want guidance", m.tab)
	}

	m = updateTrackGlyphPreviewForTest(t, m, "4")
	if m.tab != trackGlyphTabGuidance {
		t.Fatalf("tab = %v, want direct guidance", m.tab)
	}
}

func TestTrackGlyphPreviewProgressPercentControls(t *testing.T) {
	m := newTrackGlyphPreviewModel()
	m.tab = trackGlyphTabProgress
	m.focus = progressRowIndexForTest(t, trackProgressRendererAsciiHash)

	m = updateTrackGlyphPreviewForTest(t, m, "right")
	if got := m.progressStates[m.focus].percent; got != 55 {
		t.Fatalf("right percent = %d, want 55", got)
	}
	m = updateTrackGlyphPreviewForTest(t, m, "left")
	if got := m.progressStates[m.focus].percent; got != 50 {
		t.Fatalf("left percent = %d, want 50", got)
	}

	m.progressStates[m.focus].percent = 100
	m = updateTrackGlyphPreviewForTest(t, m, "right")
	if got := m.progressStates[m.focus].percent; got != 100 {
		t.Fatalf("right at max percent = %d, want 100", got)
	}
	m.progressStates[m.focus].percent = 0
	m = updateTrackGlyphPreviewForTest(t, m, "left")
	if got := m.progressStates[m.focus].percent; got != 0 {
		t.Fatalf("left at min percent = %d, want 0", got)
	}
	m.progressStates[m.focus].percent = 75
	m = updateTrackGlyphPreviewForTest(t, m, "r")
	if got := m.progressStates[m.focus].percent; got != 0 {
		t.Fatalf("reset percent = %d, want 0", got)
	}
}

func TestTrackGlyphPreviewProgressSpaceCyclesSamplesAndPhases(t *testing.T) {
	m := newTrackGlyphPreviewModel()
	m.tab = trackGlyphTabProgress
	m.focus = progressRowIndexForTest(t, trackProgressRendererThreeSample)

	m = updateTrackGlyphPreviewForTest(t, m, " ")
	if got := m.progressStates[m.focus].sample; got != 2 {
		t.Fatalf("space sample = %d, want 2", got)
	}
	m = updateTrackGlyphPreviewForTest(t, m, "r")
	if got := m.progressStates[m.focus].sample; got != 0 {
		t.Fatalf("reset sample = %d, want 0", got)
	}

	m.focus = progressRowIndexForTest(t, trackProgressRendererTaskPhaseBadge)
	m = updateTrackGlyphPreviewForTest(t, m, " ")
	if got := m.progressStates[m.focus].phase; got != 2 {
		t.Fatalf("space phase = %d, want 2", got)
	}
	m = updateTrackGlyphPreviewForTest(t, m, "r")
	if got := m.progressStates[m.focus].phase; got != 0 {
		t.Fatalf("reset phase = %d, want 0", got)
	}
}

func updateTrackGlyphPreviewForTest(t *testing.T, m trackGlyphPreviewModel, key string) trackGlyphPreviewModel {
	t.Helper()
	model, _ := m.Update(keyMsgFor(key))
	got, ok := model.(trackGlyphPreviewModel)
	if !ok {
		t.Fatalf("Update returned %T, want trackGlyphPreviewModel", model)
	}
	return got
}

func progressRowIndexForTest(t *testing.T, renderer trackProgressRenderer) int {
	t.Helper()
	for i, row := range trackProgressRows() {
		if row.renderer == renderer {
			return i
		}
	}
	t.Fatalf("progress row renderer %v not found", renderer)
	return 0
}
