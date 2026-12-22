package ui

import (
	"testing"
	"time"
)

func TestUIPerfDrainLogsDoesNotEmitRuntimeLogs(t *testing.T) {
	p := newUIPerfState()
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	ctx := uiPerfContext{Tab: "routing", Width: 120, Height: 40, Logs: 7, Clients: 2, SystemScanBusy: true}

	p.begin("key", base)
	p.finishUpdate(40 * time.Millisecond)
	p.finishRender(80*time.Millisecond, base.Add(130*time.Millisecond))

	if logs := p.drainLogs(base.Add(time.Second), ctx); len(logs) != 0 {
		t.Fatalf("ui perf should not emit runtime logs, got %+v", logs)
	}
}

func TestUIPerfStatsIncludesP95(t *testing.T) {
	p := newUIPerfState()
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	for i := 0; i < 5; i++ {
		start := base.Add(time.Duration(i) * time.Second)
		p.begin("key", start)
		p.finishUpdate(time.Millisecond)
		p.finishRender(time.Millisecond, start.Add(time.Duration(10+i)*time.Millisecond))
	}

	stats := p.stats()
	if stats.Frames != 5 || stats.P95 <= 0 {
		t.Fatalf("stats = %+v, want five frames with non-zero p95", stats)
	}
}
