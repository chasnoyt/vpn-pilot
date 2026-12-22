package ui

import (
	"fmt"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

func pacingTestModel() model {
	m := newModelWithProfiles(10, "corp-full", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 180, 50
	return m
}

func pacingLogEntry(i int) events.LogEntry {
	e := events.LogEntry{At: time.Unix(1_700_000_000+int64(i), 0), Level: events.LvlError, Source: events.SrcSingBox,
		Msg: fmt.Sprintf("ERROR[%d] [%d 12ms] outbound/urltest[ru-exit-home]: dial tcp 192.0.2.%d:443: no route to internet", i, i, i%250)}
	switch i % 3 {
	case 1: // hidden on screen: supervisor INFO
		e.Level, e.Source, e.Msg = events.LvlInfo, events.SrcSupervisor, fmt.Sprintf("nrptguard: no-op %d", i)
	case 2: // shown: supervisor WARN with a client column
		e.Level, e.Source, e.Client, e.Msg = events.LvlWarn, events.SrcSupervisor, "ac-corp", fmt.Sprintf("ac-corp CLI attempt failed %d", i)
	}
	return e
}

// fullRenderContent is the pre-cache rendering: every entry, every time.
func fullRenderContent(m model) string {
	m.logRenderedWidth = -1
	m.rebuildLogView()
	return m.logView.GetContent()
}

// The incremental path (render one line per append, shift the cache with the
// ring) must produce exactly what a from-scratch render of the ring produces —
// including after the 500-entry ring wrapped and with hidden entries mixed in.
func TestLogView_IncrementalMatchesFullRender(t *testing.T) {
	m := pacingTestModel()
	for i := 0; i < logRingCap+137; i++ {
		m.appendLog(pacingLogEntry(i))
	}
	if len(m.logs) != logRingCap || len(m.logRendered) != logRingCap {
		t.Fatalf("ring/cache length = %d/%d, want %d", len(m.logs), len(m.logRendered), logRingCap)
	}
	got := m.logView.GetContent()
	if want := fullRenderContent(m); got != want {
		t.Fatalf("incremental content differs from full render\n got tail: %q\nwant tail: %q", tail(got), tail(want))
	}
}

func TestLogView_ResizeRerendersAtNewWidth(t *testing.T) {
	m := pacingTestModel()
	for i := 0; i < 40; i++ {
		m.appendLog(pacingLogEntry(i))
	}
	m.width = 100 // below the 150-column client layout
	m.rebuildLogView()
	if m.logRenderedWidth != logViewportWidth(100) {
		t.Fatalf("cache width = %d, want %d", m.logRenderedWidth, logViewportWidth(100))
	}
	got := m.logView.GetContent()
	if want := fullRenderContent(m); got != want {
		t.Fatalf("content after resize differs from a full render at the new width")
	}
	m.appendLog(pacingLogEntry(40))
	if got, want := m.logView.GetContent(), fullRenderContent(m); got != want {
		t.Fatalf("append after resize rendered at the old width")
	}
}

func TestLogView_ClearKeepsCacheAligned(t *testing.T) {
	m := pacingTestModel()
	for i := 0; i < 10; i++ {
		m.appendLog(pacingLogEntry(i))
	}
	m.clearLogs()
	if len(m.logs) != 0 || len(m.logRendered) != 0 || m.logView.GetContent() != "" {
		t.Fatalf("clear left logs=%d rendered=%d content=%q", len(m.logs), len(m.logRendered), m.logView.GetContent())
	}
	m.appendLog(pacingLogEntry(0))
	if got, want := m.logView.GetContent(), fullRenderContent(m); got != want {
		t.Fatalf("append after clear: %q, want %q", got, want)
	}
}

// Pacing off (the default every test model gets): each message rebuilds.
func TestFramePacing_OffByDefaultRendersEveryMessage(t *testing.T) {
	m := pacingTestModel()
	_ = m.View()
	before := m.frame.builds
	for i := 0; i < 3; i++ {
		next, cmd := m.Update(logBatchMsg{pacingLogEntry(i)})
		m = next.(model)
		if cmd != nil {
			t.Fatalf("unpaced model scheduled a redraw")
		}
		_ = m.View()
	}
	if got := m.frame.builds - before; got != 3 {
		t.Fatalf("builds = %d, want 3", got)
	}
}

func TestFramePacing_DefersBackgroundRebuildAndSchedulesCatchUp(t *testing.T) {
	m := pacingTestModel()
	m.frame.enablePacing()
	_ = m.View()
	builds := m.frame.builds
	// Simulate an expensive frame: the duty cap stretches the gap to the 1 s ceiling.
	m.frame.buildDur = 60 * time.Millisecond
	m.frame.builtAt = time.Now()

	next, cmd := m.Update(logBatchMsg{pacingLogEntry(1)})
	m = next.(model)
	_ = m.View()
	if m.frame.builds != builds {
		t.Fatalf("background message rebuilt the frame inside the pacing gap")
	}
	if cmd == nil || !m.frame.redrawPending || !m.frame.dirty {
		t.Fatalf("deferred frame has no catch-up: cmd=%v pending=%v dirty=%v", cmd != nil, m.frame.redrawPending, m.frame.dirty)
	}
	// A second background message must not queue a second wake-up.
	next, cmd = m.Update(logBatchMsg{pacingLogEntry(2)})
	m = next.(model)
	if cmd != nil {
		t.Fatalf("second deferred message scheduled another redraw")
	}

	// The wake-up arrives after the gap: the dirty frame renders.
	m.frame.builtAt = time.Now().Add(-time.Second)
	next, _ = m.Update(frameRedrawMsg{})
	m = next.(model)
	_ = m.View()
	if m.frame.builds != builds+1 || m.frame.dirty || m.frame.redrawPending {
		t.Fatalf("catch-up render: builds=%d (want %d) dirty=%v pending=%v", m.frame.builds, builds+1, m.frame.dirty, m.frame.redrawPending)
	}
}

func TestFramePacing_KeyRendersImmediately(t *testing.T) {
	m := pacingTestModel()
	m.frame.enablePacing()
	_ = m.View()
	builds := m.frame.builds
	m.frame.buildDur = 80 * time.Millisecond
	m.frame.builtAt = time.Now()

	next, _ := m.Update(keyMsgFor("down"))
	m = next.(model)
	_ = m.View()
	if m.frame.builds != builds+1 {
		t.Fatalf("key press waited for the pacing gap (builds %d -> %d)", builds, m.frame.builds)
	}
}

func TestFramePacing_GapIsBoundedByDutyAndCeiling(t *testing.T) {
	f := newFrameCache()
	f.enablePacing()
	now := time.Now()
	f.builtAt = now
	for _, tc := range []struct {
		build time.Duration
		want  time.Duration
	}{
		{2 * time.Millisecond, framePaceBase},
		{40 * time.Millisecond, 40 * time.Millisecond * framePaceDuty},
		{500 * time.Millisecond, framePaceMax},
	} {
		f.buildDur = tc.build
		if got := f.nextAllowed().Sub(now); got != tc.want {
			t.Errorf("build %v: gap %v, want %v", tc.build, got, tc.want)
		}
	}
}

func tail(s string) string {
	if len(s) > 160 {
		return s[len(s)-160:]
	}
	return s
}

// One sing-box error line arriving on a full ring: the shape of an outage.
func BenchmarkDashboardLogLineFullRing(b *testing.B) {
	m := pacingTestModel()
	for i := 0; i < logRingCap; i++ {
		m.appendLog(pacingLogEntry(i))
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		next, _ := m.Update(logBatchMsg{pacingLogEntry(i)})
		m = next.(model)
	}
}
