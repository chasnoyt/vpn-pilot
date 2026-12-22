package ui

import (
	"fmt"
	"strings"
)

func (m model) renderPerfPanel(width int) string {
	m.ensureRuntimeState()
	stats := m.perf.stats()
	lastSlow := "none"
	if !m.perf.lastSlow.At.IsZero() {
		s := m.perf.lastSlow
		lastSlow = fmt.Sprintf("%s frame=%s update=%s render=%s",
			s.Kind, roundPerf(s.FrameDur), roundPerf(s.UpdateDur), roundPerf(s.RenderDur))
	}
	lastDiscovery := "not yet"
	if !m.perf.lastDiscoveryAt.IsZero() {
		lastDiscovery = fmt.Sprintf("%s at %s", roundPerf(m.perf.lastDiscoveryDuration), m.perf.lastDiscoveryAt.Format("15:04:05"))
	}
	lines := []string{
		headerStyle.Render("ui latency"),
		detailFieldLine("frames", fmt.Sprintf("%d", stats.Frames), 16),
		detailFieldLine("p50", roundPerf(stats.P50), 16),
		detailFieldLine("p95", roundPerf(stats.P95), 16),
		detailFieldLine("max", roundPerf(stats.Max), 16),
		detailFieldLine("slow", fmt.Sprintf("%d", m.perf.slowCount), 16),
		detailFieldLine("discovery", lastDiscovery, 16),
		"",
		headerStyle.Render("last slow"),
		truncateTail(lastSlow, maxInt(16, width-4)),
		"",
		dimStyle.Render("[F12] hide perf"),
	}
	if width < 60 {
		return "Perf\n" + strings.Join(lines, "\n")
	}
	return boxed(" UI perf ", strings.Join(lines, "\n"), borderDim, width)
}

func (m model) perfVisible() bool {
	return m.perf != nil && m.perf.visible
}
