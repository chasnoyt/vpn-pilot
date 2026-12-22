package ui

import (
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/events"
)

type frameCache struct {
	dirty  bool
	frame  string
	builds int
	// width/height the cached frame was rendered for. A resize updates
	// m.width/m.height but several WindowSizeMsg handlers don't mark the cache
	// dirty; without this guard cachedFrame would re-emit a frame built for the
	// previous (wider) terminal into the resized one, overflowing real columns
	// and corrupting the altscreen diff on Windows (garbled TIME column + stray
	// message residue). Rebuilding whenever the dimensions change covers every
	// resize path at one point.
	width  int
	height int

	// Background pacing (production only; the zero value renders on every
	// message, which is what tests rely on). Bubbletea calls View after every
	// message, and a full dashboard frame costs 40-80 ms on the dev box. With
	// the spinner ticking 10/s while any client sits in Starting/Restarting/
	// Frozen, or a sing-box error burst on a network outage, the single UI
	// goroutine spent whole cores re-rendering frames nobody could read
	// (2026-10-02). A paced frame is rebuilt at most once per
	// max(paceBase, paceDuty x last build time), capped at paceMax; key presses
	// mark the next frame urgent and render immediately.
	paceBase time.Duration
	paceDuty int
	paceMax  time.Duration

	urgent        bool          // next View renders regardless of pacing (user input)
	builtAt       time.Time     // when the cached frame was rendered
	buildDur      time.Duration // how long that render took
	redrawPending bool          // a frameRedrawMsg is already scheduled
	deferred      int           // background rebuilds skipped by pacing (diagnostics)
}

// frameRedrawMsg wakes the program to render a frame that pacing deferred.
type frameRedrawMsg struct{}

// The dashboard requests a full frame several times a second even when idle
// (1 s tick, adapter stats, clash snapshot), and a frame costs 40-80 ms, so
// the duty cap is what the TUI costs at rest: 10 gave a steady 9-11% of a
// core on b242 (2026-10-02), 20 halves it. The 1 s ceiling bounds staleness.
const (
	framePaceBase = 100 * time.Millisecond // fastest background refresh: 10/s
	framePaceDuty = 20                     // rebuilds take at most ~1/20 of one core
	framePaceMax  = time.Second            // a deferred change is on screen within 1s
)

func newFrameCache() *frameCache {
	return &frameCache{dirty: true}
}

// enablePacing switches the cache to production pacing. Called by Run only.
func (f *frameCache) enablePacing() {
	f.paceBase, f.paceDuty, f.paceMax = framePaceBase, framePaceDuty, framePaceMax
}

func (f *frameCache) pacing() bool { return f.paceBase > 0 }

// nextAllowed is the earliest moment a background rebuild may run.
func (f *frameCache) nextAllowed() time.Time {
	gap := f.paceBase
	if f.paceDuty > 0 {
		if d := f.buildDur * time.Duration(f.paceDuty); d > gap {
			gap = d
		}
	}
	if f.paceMax > 0 && gap > f.paceMax {
		gap = f.paceMax
	}
	return f.builtAt.Add(gap)
}

func (m *model) ensureRuntimeState() {
	if m.frame == nil {
		m.frame = newFrameCache()
	}
	if m.derived == nil {
		m.derived = &derivedCache{}
	}
	if m.perf == nil {
		m.perf = newUIPerfState()
	}
}

func (m *model) invalidateFrame() {
	m.ensureRuntimeState()
	m.frame.dirty = true
}

func (m *model) invalidateDerived() {
	m.ensureRuntimeState()
	m.derived = &derivedCache{}
	m.frame.dirty = true
}

func (m model) cachedFrame() string {
	m.ensureRuntimeState()
	f := m.frame
	sameSize := f.width == m.width && f.height == m.height
	if !f.dirty && f.frame != "" && sameSize {
		return f.frame
	}
	if f.pacing() && !f.urgent && f.frame != "" && sameSize && time.Now().Before(f.nextAllowed()) {
		// Stale by design: frameRedrawCmd has scheduled the catch-up render.
		f.deferred++
		return f.frame
	}
	start := time.Now()
	f.frame = terminalSafeGlyphs(m.renderString())
	f.buildDur = time.Since(start)
	f.builtAt = time.Now()
	f.dirty = false
	f.urgent = false
	f.width = m.width
	f.height = m.height
	f.builds++
	return f.frame
}

// frameRedrawCmd schedules one catch-up render when pacing is holding back a
// dirty frame; nil when nothing is deferred or a wake-up is already queued.
func (m *model) frameRedrawCmd(now time.Time) tea.Cmd {
	m.ensureRuntimeState()
	f := m.frame
	if !f.pacing() || !f.dirty || f.urgent || f.redrawPending || f.frame == "" {
		return nil
	}
	wait := f.nextAllowed().Sub(now)
	if wait <= 0 {
		return nil // View renders right after this Update
	}
	f.redrawPending = true
	return tea.Tick(wait, func(time.Time) tea.Msg { return frameRedrawMsg{} })
}

type derivedCache struct {
	attentionOK bool
	attention   []attentionItem

	actionsOK bool
	actions   []actionLine

	visibleFindingsOK bool
	visibleFindings   []events.ConfigFinding

	visibleProbeFindingsOK bool
	visibleProbeFindings   []events.ConfigFinding

	routingRowsOK bool
	routingRows   []dashboardRouteRow

	diagnoseRowsOK bool
	diagnoseRows   []dashboardRouteRow

	conflictRowsOK bool
	conflictRows   []conflictRow
}
