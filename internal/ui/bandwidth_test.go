package ui

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/probe"
)

func newBandwidthTestModel() model {
	cfg := &config.Config{
		SingBox: config.SingBox{TUNInterface: "VPN Pilot (sing-box-tun)"},
	}
	m := newModel(0, nil)
	m.cfg = cfg
	return m
}

func TestApplyAdapterStatsMsg_FirstCallSeedsPrev(t *testing.T) {
	m := newBandwidthTestModel()
	now := time.Now()
	stats := []discover.AdapterStat{
		{Name: "VPN Pilot (sing-box-tun)", RxBytes: 1000, TxBytes: 2000, At: now},
		{Name: "Ethernet", RxBytes: 5000, TxBytes: 6000, At: now},
	}
	m.applyAdapterStatsMsg(adapterStatsMsg{stats: stats, at: now})

	if len(m.tunRxRateRing) != 0 || len(m.tunTxRateRing) != 0 {
		t.Errorf("first call should not push rates (no prev): %v %v", m.tunRxRateRing, m.tunTxRateRing)
	}
	if len(m.prevAdapterStats) != 2 {
		t.Errorf("prev should be set, got %d", len(m.prevAdapterStats))
	}
}

func TestApplyAdapterStatsMsg_DeltaRates(t *testing.T) {
	m := newBandwidthTestModel()
	t0 := time.Now()
	t1 := t0.Add(time.Second)
	first := []discover.AdapterStat{
		{Name: "VPN Pilot (sing-box-tun)", RxBytes: 1000, TxBytes: 2000, At: t0},
	}
	second := []discover.AdapterStat{
		{Name: "VPN Pilot (sing-box-tun)", RxBytes: 2000, TxBytes: 3500, At: t1},
	}
	m.applyAdapterStatsMsg(adapterStatsMsg{stats: first, at: t0})
	m.applyAdapterStatsMsg(adapterStatsMsg{stats: second, at: t1})

	if len(m.tunRxRateRing) != 1 || m.tunRxRateRing[0] != 1000 {
		t.Errorf("RX rate: %v, want [1000]", m.tunRxRateRing)
	}
	if len(m.tunTxRateRing) != 1 || m.tunTxRateRing[0] != 1500 {
		t.Errorf("TX rate: %v, want [1500]", m.tunTxRateRing)
	}
	if ring, ok := m.adapterRateRings["VPN Pilot (sing-box-tun)"]; !ok || ring[0] != 2500 {
		t.Errorf("adapter ring: %v, want [2500]", ring)
	}
}

func TestApplyAdapterStatsMsg_RingCappedAtBudget(t *testing.T) {
	m := newBandwidthTestModel()
	for i := 0; i < bandwidthRingCap+10; i++ {
		ts := time.Unix(int64(i), 0)
		stats := []discover.AdapterStat{
			{Name: "Ethernet", RxBytes: uint64(i * 100), TxBytes: 0, At: ts},
		}
		m.applyAdapterStatsMsg(adapterStatsMsg{stats: stats, at: ts})
	}
	ring := m.adapterRateRings["Ethernet"]
	if len(ring) > bandwidthRingCap {
		t.Errorf("ring grew beyond cap: %d > %d", len(ring), bandwidthRingCap)
	}
}

func TestApplyAdapterStatsMsg_CounterResetIgnored(t *testing.T) {
	m := newBandwidthTestModel()
	t0 := time.Now()
	t1 := t0.Add(time.Second)
	m.applyAdapterStatsMsg(adapterStatsMsg{
		stats: []discover.AdapterStat{{Name: "VPN Pilot (sing-box-tun)", RxBytes: 5000, TxBytes: 5000, At: t0}},
		at:    t0,
	})
	m.applyAdapterStatsMsg(adapterStatsMsg{
		stats: []discover.AdapterStat{{Name: "VPN Pilot (sing-box-tun)", RxBytes: 100, TxBytes: 100, At: t1}},
		at:    t1,
	})
	if m.tunRxRateRing[0] != 0 {
		t.Errorf("counter reset should yield 0 RX, got %v", m.tunRxRateRing[0])
	}
	if m.tunTxRateRing[0] != 0 {
		t.Errorf("counter reset should yield 0 TX, got %v", m.tunTxRateRing[0])
	}
}

func TestHeaderBandwidth_EmptyRings(t *testing.T) {
	m := newBandwidthTestModel()
	got := m.headerBandwidth()
	want := strings.Repeat(" ", headerBandwidthFixedWidth)
	if got != want {
		t.Errorf("empty rings should yield %d-cell whitespace placeholder so right-side elements don't shift on first sample, got %q (len=%d)", headerBandwidthFixedWidth, got, len(got))
	}
}

func TestHeaderBandwidth_FixedWidthRegardlessOfRate(t *testing.T) {
	// Pin the contract that the header strip is the same cell width whether
	// rates are "0" (1 char), "12B" (3), "1.2K" (4), "999K" (4), "1.5G" (4),
	// etc. — otherwise the profile chip jumps around as throughput changes.
	cases := []struct {
		name   string
		rxRing []float64
		txRing []float64
	}{
		{name: "zero", rxRing: []float64{0}, txRing: []float64{0}},
		{name: "tiny bytes", rxRing: []float64{12}, txRing: []float64{500}},
		{name: "kilobyte", rxRing: []float64{1024 * 5}, txRing: []float64{1024 * 2}},
		{name: "megabyte", rxRing: []float64{1024 * 1024 * 50}, txRing: []float64{1024 * 1024 * 999}},
		{name: "gigabyte", rxRing: []float64{1024 * 1024 * 1024 * 1.5}, txRing: []float64{1024 * 1024 * 1024 * 1.5}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := newBandwidthTestModel()
			m.tunRxRateRing = tc.rxRing
			m.tunTxRateRing = tc.txRing
			got := m.headerBandwidth()
			// Account for sparkline width being a UTF-8 ramp (1 cell per rune)
			// when terminal uses Unicode and pure space when Hidden — both
			// equal headerBandwidthSparkWidth runes, so RuneCount works for
			// either path. ASCII rate labels are 1 byte == 1 rune.
			runes := utf8.RuneCountInString(got)
			if runes != headerBandwidthFixedWidth {
				t.Errorf("rate=%s: got %d cells (%q), want %d", tc.name, runes, got, headerBandwidthFixedWidth)
			}
		})
	}
}

func TestHeaderBandwidth_RendersRatesAndSparkline(t *testing.T) {
	m := newBandwidthTestModel()
	m.tunRxRateRing = []float64{0, 100, 500, 1024 * 5}
	m.tunTxRateRing = []float64{0, 50, 200, 1024 * 2}
	got := m.headerBandwidth()
	if got == "" {
		t.Fatal("expected non-empty header bandwidth")
	}
	if !strings.Contains(got, "5.0K") {
		t.Errorf("expected RX rate 5.0K, got %q", got)
	}
	if !strings.Contains(got, "2.0K") {
		t.Errorf("expected TX rate 2.0K, got %q", got)
	}
}

func TestApplyClashSnapshotMsg_DeltaRates(t *testing.T) {
	m := newBandwidthTestModel()
	t0 := time.Now()
	first := probe.ClashSnapshot{
		Connections: []probe.ClashConn{{Chains: []string{"karing"}, Upload: 100, Download: 200}},
		At:          t0,
	}
	m.applyClashSnapshotMsg(clashSnapshotMsg{snapshot: first})

	if len(m.clientByteRings["karing"]) != 0 {
		t.Errorf("first snapshot should not push (no prev): %v", m.clientByteRings["karing"])
	}

	second := probe.ClashSnapshot{
		Connections: []probe.ClashConn{{Chains: []string{"karing"}, Upload: 250, Download: 500}},
		At:          t0.Add(time.Second),
	}
	m.applyClashSnapshotMsg(clashSnapshotMsg{snapshot: second})

	ring := m.clientByteRings["karing"]
	if len(ring) != 1 {
		t.Fatalf("expected 1 sample, got %d", len(ring))
	}
	if ring[0] != 450 {
		t.Errorf("delta = %v, want 450", ring[0])
	}
}

func TestApplyClashSnapshotMsg_DroppedOutboundTrailsToZero(t *testing.T) {
	m := newBandwidthTestModel()
	t0 := time.Now()
	m.applyClashSnapshotMsg(clashSnapshotMsg{snapshot: probe.ClashSnapshot{
		Connections: []probe.ClashConn{{Chains: []string{"karing"}, Upload: 100, Download: 200}},
		At:          t0,
	}})
	m.applyClashSnapshotMsg(clashSnapshotMsg{snapshot: probe.ClashSnapshot{
		Connections: []probe.ClashConn{{Chains: []string{"karing"}, Upload: 200, Download: 300}},
		At:          t0.Add(time.Second),
	}})
	m.applyClashSnapshotMsg(clashSnapshotMsg{snapshot: probe.ClashSnapshot{
		Connections: nil,
		At:          t0.Add(2 * time.Second),
	}})
	ring := m.clientByteRings["karing"]
	if ring[len(ring)-1] != 0 {
		t.Errorf("dropped outbound should trail to 0, got %v", ring)
	}
}

func TestApplyClashSnapshotMsg_ErrPreservesRings(t *testing.T) {
	m := newBandwidthTestModel()
	t0 := time.Now()
	m.applyClashSnapshotMsg(clashSnapshotMsg{snapshot: probe.ClashSnapshot{
		Connections: []probe.ClashConn{{Chains: []string{"karing"}, Upload: 100}},
		At:          t0,
	}})
	m.applyClashSnapshotMsg(clashSnapshotMsg{snapshot: probe.ClashSnapshot{
		Connections: []probe.ClashConn{{Chains: []string{"karing"}, Upload: 200}},
		At:          t0.Add(time.Second),
	}})
	beforeLen := len(m.clientByteRings["karing"])
	m.applyClashSnapshotMsg(clashSnapshotMsg{snapshot: probe.ClashSnapshot{
		Err: "endpoint down",
		At:  t0.Add(2 * time.Second),
	}})
	if len(m.clientByteRings["karing"]) != beforeLen {
		t.Errorf("Err snapshot should not mutate rings (was %d, now %d)", beforeLen, len(m.clientByteRings["karing"]))
	}
}

func TestClientTrafficSparkline_PrefersClashOverAdapter(t *testing.T) {
	m := newBandwidthTestModel()
	m.clientByteRings = map[string][]float64{"karing": {0, 100, 200}}
	m.adapterRateRings = map[string][]float64{"some-adapter": {0, 50, 75}}
	c := ClientRow{Name: "karing", Type: "tunnel", Adapter: "some-adapter"}
	got := m.clientTrafficSparkline(c, 8)
	if !strings.Contains(got, "200B") {
		t.Errorf("expected clash byte rate 200B, got %q", got)
	}
}

func TestClientTrafficSparkline_AdapterFallback(t *testing.T) {
	m := newBandwidthTestModel()
	m.adapterRateRings = map[string][]float64{"OV-Home": {0, 1024 * 5, 1024 * 10}}
	c := ClientRow{Name: "ov-home", Type: "tunnel", Adapter: "OV-Home"}
	got := m.clientTrafficSparkline(c, 8)
	if !strings.Contains(got, "10K") {
		t.Errorf("expected adapter rate 10K, got %q", got)
	}
}

func TestClientTrafficSparkline_NoData(t *testing.T) {
	m := newBandwidthTestModel()
	c := ClientRow{Name: "karing", Type: "proxy", Port: 7890}
	if got := m.clientTrafficSparkline(c, 8); got != "" {
		t.Errorf("no data should yield empty string, got %q", got)
	}
}

func TestSumRings_RightAlignedMerge(t *testing.T) {
	a := []float64{1, 2, 3}
	b := []float64{0, 0, 0, 10, 20}
	got := sumRings(a, b)
	want := []float64{0, 0, 1, 12, 23}
	if len(got) != 5 {
		t.Fatalf("len = %d", len(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("idx %d: got %v want %v", i, got[i], want[i])
		}
	}
}

func TestEqualAdapterName(t *testing.T) {
	if !equalAdapterName("VPN Pilot (sing-box-tun)", "vpn pilot (sing-box-tun)") {
		t.Errorf("case-insensitive match failed")
	}
	if equalAdapterName("a", "ab") {
		t.Errorf("different lengths should not match")
	}
}
