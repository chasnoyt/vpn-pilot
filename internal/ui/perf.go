package ui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/events"
)

const (
	uiPerfSummaryInterval           = 30 * time.Second
	uiPerfSlowThreshold             = 100 * time.Millisecond
	uiPerfSlowLogInterval           = 5 * time.Second
	uiPerfSampleCap                 = 240
	uiPerfDiscoveryReportInterval   = 30 * time.Second
)

type uiPerfState struct {
	visible bool

	pending      bool
	pendingKind  string
	pendingStart time.Time
	updateDur    time.Duration

	samples   []uiPerfSample
	slowCount int
	maxFrame  time.Duration
	lastSlow  uiPerfSample

	lastSummaryAt time.Time
	lastSlowLogAt time.Time
	slowLogged    int

	lastDiscoveryDuration time.Duration
	lastDiscoveryAt       time.Time

	// Discovery-overhead reporting. Native discovery snapshots typically run
	// in 5–15 ms; anything above uiPerfSlowThreshold is surfaced as a one-line
	// info log to catch regressions (accidental return to a PowerShell shell-
	// out, kernel resource pressure). Rate-limited via uiPerfDiscoveryReportInterval
	// so a pathological streak doesn't flood the log.
	pendingDiscoveryReport time.Duration
	lastDiscoveryReportAt  time.Time
}

type uiPerfSample struct {
	Kind      string
	UpdateDur time.Duration
	RenderDur time.Duration
	FrameDur  time.Duration
	At        time.Time
}

type uiPerfContext struct {
	Tab            string
	Width          int
	Height         int
	Logs           int
	Clients        int
	SystemScanBusy bool
}

func newUIPerfState() *uiPerfState {
	return &uiPerfState{samples: make([]uiPerfSample, 0, uiPerfSampleCap)}
}

func uiPerfMsgKind(msg any) string {
	switch msg.(type) {
	case tea.KeyMsg:
		return "key"
	case logBatchMsg:
		return "logBatch"
	case logMsg:
		return "log"
	case eventMsg:
		return "event"
	case tickMsg:
		return "tick"
	case systemClientsMsg:
		return "systemClients"
	case spinner.TickMsg:
		return "spinner"
	default:
		return "other"
	}
}

func (p *uiPerfState) begin(kind string, at time.Time) {
	if p == nil {
		return
	}
	p.pending = true
	p.pendingKind = kind
	p.pendingStart = at
	p.updateDur = 0
}

func (p *uiPerfState) finishUpdate(d time.Duration) {
	if p == nil || !p.pending {
		return
	}
	p.updateDur = d
}

func (p *uiPerfState) finishRender(renderDur time.Duration, at time.Time) {
	if p == nil || !p.pending {
		return
	}
	frameDur := at.Sub(p.pendingStart)
	if frameDur < p.updateDur+renderDur {
		frameDur = p.updateDur + renderDur
	}
	s := uiPerfSample{
		Kind:      p.pendingKind,
		UpdateDur: p.updateDur,
		RenderDur: renderDur,
		FrameDur:  frameDur,
		At:        at,
	}
	p.pending = false
	p.samples = append(p.samples, s)
	if len(p.samples) > uiPerfSampleCap {
		copy(p.samples, p.samples[1:])
		p.samples = p.samples[:uiPerfSampleCap]
	}
	if s.FrameDur > p.maxFrame {
		p.maxFrame = s.FrameDur
	}
	if s.FrameDur >= uiPerfSlowThreshold {
		p.slowCount++
		p.lastSlow = s
	}
}

func (p *uiPerfState) noteDiscovery(duration time.Duration, at time.Time) {
	if p == nil {
		return
	}
	p.lastDiscoveryDuration = duration
	p.lastDiscoveryAt = at
	if duration >= uiPerfSlowThreshold {
		// Hold the worst pending value until drainLogs publishes it. Multiple
		// slow discoveries within the rate-limit window collapse to the worst,
		// which keeps the log signal-to-noise high.
		if duration > p.pendingDiscoveryReport {
			p.pendingDiscoveryReport = duration
		}
	}
}

func (p *uiPerfState) drainLogs(now time.Time, ctx uiPerfContext) []events.LogEntry {
	if p == nil || p.pendingDiscoveryReport <= 0 {
		return nil
	}
	if !p.lastDiscoveryReportAt.IsZero() && now.Sub(p.lastDiscoveryReportAt) < uiPerfDiscoveryReportInterval {
		return nil
	}
	msg := fmt.Sprintf("discovery_overhead_ms=%d (tab=%s) above %dms — possible regression to PowerShell shell-out or kernel pressure",
		p.pendingDiscoveryReport.Milliseconds(), ctx.Tab, uiPerfSlowThreshold.Milliseconds())
	p.pendingDiscoveryReport = 0
	p.lastDiscoveryReportAt = now
	return []events.LogEntry{{
		At:     now,
		Level:  events.LvlInfo,
		Source: events.SrcUI,
		Msg:    msg,
	}}
}

func (p *uiPerfState) kindCountsString() string {
	if p == nil || len(p.samples) == 0 {
		return "none"
	}
	order := []string{"key", "logBatch", "tick", "systemClients", "event", "spinner"}
	counts := make(map[string]int, len(order))
	other := 0
	for _, s := range p.samples {
		known := false
		for _, k := range order {
			if s.Kind == k {
				counts[k]++
				known = true
				break
			}
		}
		if !known {
			other++
		}
	}
	parts := make([]string, 0, len(order)+1)
	for _, k := range order {
		parts = append(parts, fmt.Sprintf("%s=%d", k, counts[k]))
	}
	if other > 0 {
		parts = append(parts, fmt.Sprintf("other=%d", other))
	}
	return strings.Join(parts, ",")
}

type uiPerfStats struct {
	Frames int
	P50    time.Duration
	P95    time.Duration
	Max    time.Duration
}

func (p *uiPerfState) stats() uiPerfStats {
	if p == nil || len(p.samples) == 0 {
		return uiPerfStats{}
	}
	vals := make([]time.Duration, len(p.samples))
	var max time.Duration
	for i, s := range p.samples {
		vals[i] = s.FrameDur
		if s.FrameDur > max {
			max = s.FrameDur
		}
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i] < vals[j] })
	return uiPerfStats{
		Frames: len(vals),
		P50:    percentileDuration(vals, 50),
		P95:    percentileDuration(vals, 95),
		Max:    max,
	}
}

func percentileDuration(vals []time.Duration, pct int) time.Duration {
	if len(vals) == 0 {
		return 0
	}
	idx := (len(vals)*pct + 99) / 100
	if idx <= 0 {
		idx = 1
	}
	if idx > len(vals) {
		idx = len(vals)
	}
	return vals[idx-1]
}

func roundPerf(d time.Duration) string {
	if d <= 0 {
		return "0ms"
	}
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(10 * time.Millisecond).String()
}
