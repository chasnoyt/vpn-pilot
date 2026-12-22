package ui

import (
	"testing"

	"singbox-watchdog/internal/events"
)

// TestCachedFrameRebuildsOnResize pins B106: cachedFrame must rebuild when the
// terminal dimensions change. Several tea.WindowSizeMsg handlers update
// m.width/m.height without marking the frame dirty; without the width/height
// guard cachedFrame would re-emit a frame built for the previous size into the
// resized terminal (overflowing real columns, corrupting the altscreen diff).
func TestCachedFrameRebuildsOnResize(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.ensureRuntimeState()

	m.width, m.height = 120, 40
	m.cachedFrame()
	first := m.frame.builds

	// Identical dimensions → served from cache, no rebuild.
	m.cachedFrame()
	if m.frame.builds != first {
		t.Fatalf("cache hit expected on identical dimensions; builds %d -> %d", first, m.frame.builds)
	}

	// Width change → must rebuild for the new width.
	m.width = 80
	m.cachedFrame()
	if m.frame.builds == first {
		t.Fatalf("rebuild expected after width change; builds stayed at %d", first)
	}
	afterWidth := m.frame.builds

	// Height change → must rebuild too.
	m.height = 24
	m.cachedFrame()
	if m.frame.builds == afterWidth {
		t.Fatalf("rebuild expected after height change; builds stayed at %d", afterWidth)
	}
}
