package ui

import (
	"context"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/probe"
)

// refreshAdapterStatsCmd reads Get-NetAdapterStatistics into a per-tick
// snapshot. The cmd is fire-and-forget: result is dispatched as
// adapterStatsMsg and consumed by applyAdapterStatsMsg.
func refreshAdapterStatsCmd() tea.Cmd {
	return func() tea.Msg {
		return adapterStatsMsg{
			stats: discover.AdapterStatistics(),
			at:    time.Now(),
		}
	}
}

// refreshClashSnapshotCmd polls sing-box's clash_api /version + /connections
// once. When the client is nil (clash_api disabled or not configured), the
// cmd returns an empty snapshot with an Err so the UI can render "pending"
// without a network call.
func refreshClashSnapshotCmd(c *probe.ClashClient) tea.Cmd {
	return func() tea.Msg {
		if c == nil {
			return clashSnapshotMsg{snapshot: probe.ClashSnapshot{
				At:  time.Now(),
				Err: "clash_api not configured",
			}}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		return clashSnapshotMsg{snapshot: c.Snapshot(ctx)}
	}
}

// SetClashClient wires the clash_api client into the model. Called from
// ui.Run after the cfg is finalised. Safe to pass nil — disables polling.
func (m *model) SetClashClient(c *probe.ClashClient) {
	m.clashClient = c
}

// applyAdapterStatsMsg computes per-adapter byte-per-second deltas from the
// previous snapshot and pushes the sing-box TUN total into the bandwidth
// rings. Adapter rate rings (per-name) feed the per-client fallback in T.9.
// applyAdapterStatsMsg refreshes the bandwidth rings. The TUN rx/tx rings
// (header sparkline) are always updated — the strip is visible on every tab.
// The per-adapter rate rings (used by Dashboard's per-client TRAFFIC column)
// are only updated when tabDashboard is active; on other tabs the column is
// invisible and writing to its rings is wasted work. The rings catch up
// naturally over the next ~60 ticks when the user navigates back.
func (m *model) applyAdapterStatsMsg(msg adapterStatsMsg) {
	m.adapterStatsBusy = false
	if !m.prevAdapterStatsAt.IsZero() && len(m.prevAdapterStats) > 0 {
		dt := msg.at.Sub(m.prevAdapterStatsAt).Seconds()
		if dt > 0 {
			updatePerClient := m.activeTab == tabDashboard
			if updatePerClient && m.adapterRateRings == nil {
				m.adapterRateRings = make(map[string][]float64, len(msg.stats))
			}
			tunName := ""
			if m.cfg != nil {
				tunName = m.cfg.SingBox.TUNInterface
			}
			var rxRate, txRate float64
			for _, cur := range msg.stats {
				prev, ok := discover.FindStat(m.prevAdapterStats, cur.Name)
				if !ok {
					continue
				}
				rx, tx := discover.RateBetween(prev, cur)
				if updatePerClient {
					m.adapterRateRings[cur.Name] = pushBandwidthRing(m.adapterRateRings[cur.Name], rx+tx)
				}
				if tunName != "" && equalAdapterName(cur.Name, tunName) {
					rxRate = rx
					txRate = tx
				}
			}
			m.tunRxRateRing = pushBandwidthRing(m.tunRxRateRing, rxRate)
			m.tunTxRateRing = pushBandwidthRing(m.tunTxRateRing, txRate)
		}
	}
	m.prevAdapterStats = msg.stats
	m.prevAdapterStatsAt = msg.at
}

// applyClashSnapshotMsg captures the latest connection snapshot and updates
// per-outbound byte rings for per-client sparklines.
func (m *model) applyClashSnapshotMsg(msg clashSnapshotMsg) {
	m.clashSnapshotBusy = false
	m.clashSnapshot = msg.snapshot
	m.clashSnapshotAt = msg.snapshot.At
	if msg.snapshot.Err != "" {
		// Endpoint unreachable: keep prev rings untouched so the UI shows the
		// last known state for a few ticks before fading.
		return
	}
	if m.clientByteRings == nil {
		m.clientByteRings = make(map[string][]float64)
	}
	curr := probe.AggregateByOutbound(msg.snapshot.Connections)
	if m.prevClashByOutbound != nil {
		for outbound, total := range curr {
			prev := m.prevClashByOutbound[outbound]
			var delta float64
			if total >= prev {
				delta = float64(total - prev)
			}
			m.clientByteRings[outbound] = pushBandwidthRing(m.clientByteRings[outbound], delta)
		}
		// Outbounds that were active last tick but absent now: push 0 so the
		// sparkline trails off naturally instead of freezing on the last value.
		for outbound := range m.prevClashByOutbound {
			if _, still := curr[outbound]; !still {
				m.clientByteRings[outbound] = pushBandwidthRing(m.clientByteRings[outbound], 0)
			}
		}
	}
	m.prevClashByOutbound = curr
}

// equalAdapterName matches adapter names with the same case-insensitive
// semantics as discover.FindStat. Inlined here so model code does not have
// to import strings just for this one comparison.
func equalAdapterName(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if ca >= 'A' && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if cb >= 'A' && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

// Fixed cell width for the header bandwidth strip — kept stable across all
// rate magnitudes and even when no samples have arrived yet, so the profile
// chip and attention text to the right of it never shift around. Layout:
//
//	" ↓RRRR ↑TTTT SSSSSSSS "
//	 1+1+ 4 +1+1+ 4 +1+ 8  +1
//
// Each FormatRate() output is right-padded to headerBandwidthRateWidth so
// "0", "12B", "1.2K", "999K", "1.5G" all occupy 4 cells. Sparkline width is
// the same constant the function passed to Sparkline() (kept here so the
// budget breakdown is verifiable at a glance).
const (
	headerBandwidthRateWidth  = 4
	headerBandwidthSparkWidth = 8
	headerBandwidthFixedWidth = 1 + 1 + headerBandwidthRateWidth + 1 + 1 + headerBandwidthRateWidth + 1 + headerBandwidthSparkWidth + 1
)

// headerBandwidth renders the sing-box TUN throughput indicator for the
// header strip: "↓12K  ↑45K  ▁▃▇▅▂   ". Always returns a string of exactly
// headerBandwidthFixedWidth cells — empty rings yield all spaces — so the
// elements rendered to its right (profile chip, attention text, clock) do
// not jitter on first sample or when a rate label grows/shrinks.
func (m model) headerBandwidth() string {
	if len(m.tunRxRateRing) == 0 && len(m.tunTxRateRing) == 0 {
		return strings.Repeat(" ", headerBandwidthFixedWidth)
	}
	rx, tx := lastValue(m.tunRxRateRing), lastValue(m.tunTxRateRing)
	sum := sumRings(m.tunRxRateRing, m.tunTxRateRing)
	spark := Sparkline(sum, headerBandwidthSparkWidth)
	upArrow, downArrow := bandwidthArrows()
	return " " + downArrow + padHeaderRate(FormatRate(rx)) + " " + upArrow + padHeaderRate(FormatRate(tx)) + " " + spark + " "
}

// padHeaderRate right-pads a FormatRate output to a constant width so the
// header strip total width is invariant to rate magnitude. FormatRate always
// returns pure ASCII, so byte length == cell width here.
func padHeaderRate(s string) string {
	if len(s) >= headerBandwidthRateWidth {
		return s
	}
	return s + strings.Repeat(" ", headerBandwidthRateWidth-len(s))
}

func bandwidthArrows() (up, down string) {
	if shouldUseASCIIGlyphs() {
		return "^", "v"
	}
	return "↑", "↓"
}

func lastValue(ring []float64) float64 {
	if len(ring) == 0 {
		return 0
	}
	return ring[len(ring)-1]
}

func sumRings(a, b []float64) []float64 {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	out := make([]float64, n)
	// Right-align both rings: the last value of each should land at out[n-1]
	// regardless of whether one ring has more samples than the other.
	offA := n - len(a)
	offB := n - len(b)
	for i := 0; i < len(a); i++ {
		out[i+offA] += a[i]
	}
	for i := 0; i < len(b); i++ {
		out[i+offB] += b[i]
	}
	return out
}

// clientTrafficSparkline returns a per-client sparkline + rate label suitable
// for the Dashboard TRAFFIC column. It prefers clash_api outbound aggregation
// (when the endpoint is reachable and the client name matches an outbound)
// and falls back to per-adapter byte rates for tunnel clients with a known
// adapter name. Returns "" when no data source is available — the column
// renders an em dash in that case.
func (m model) clientTrafficSparkline(c ClientRow, sparkWidth int) string {
	if sparkWidth <= 0 {
		return ""
	}
	if ring, ok := m.clientByteRings[c.Name]; ok && len(ring) > 0 {
		spark := Sparkline(ring, sparkWidth)
		return spark + " " + FormatRate(lastValue(ring))
	}
	if c.Type == "tunnel" && c.Adapter != "" {
		if ring, ok := m.adapterRateRings[c.Adapter]; ok && len(ring) > 0 {
			spark := Sparkline(ring, sparkWidth)
			return spark + " " + FormatRate(lastValue(ring))
		}
	}
	return ""
}
