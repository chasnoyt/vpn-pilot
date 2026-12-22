package discover

import (
	"errors"
	"testing"
	"time"
)

func TestAdapterStatistics_StubFailure(t *testing.T) {
	orig := adapterStatsFn
	t.Cleanup(func() { adapterStatsFn = orig })
	adapterStatsFn = func() ([]AdapterStat, error) {
		return nil, errors.New("iftable2 unavailable")
	}
	if got := AdapterStatistics(); got != nil {
		t.Fatalf("expected nil on failure, got %+v", got)
	}
}

func TestAdapterStatistics_StubSuccess(t *testing.T) {
	orig := adapterStatsFn
	t.Cleanup(func() { adapterStatsFn = orig })
	adapterStatsFn = func() ([]AdapterStat, error) {
		return []AdapterStat{{Name: "Test", RxBytes: 100, TxBytes: 200}}, nil
	}
	got := AdapterStatistics()
	if len(got) != 1 || got[0].Name != "Test" {
		t.Fatalf("unexpected: %+v", got)
	}
	if got[0].At.IsZero() {
		t.Errorf("At should be filled by AdapterStatistics()")
	}
}

func TestFindStat(t *testing.T) {
	stats := []AdapterStat{
		{Name: "Ethernet", RxBytes: 1},
		{Name: "VPN Pilot (sing-box-tun)", RxBytes: 99},
	}
	got, ok := FindStat(stats, "vpn pilot (sing-box-tun)")
	if !ok || got.RxBytes != 99 {
		t.Errorf("case-insensitive lookup failed: %+v %v", got, ok)
	}
	if _, ok := FindStat(stats, ""); ok {
		t.Errorf("empty name should not match")
	}
	if _, ok := FindStat(stats, "missing"); ok {
		t.Errorf("missing should not match")
	}
}

func TestRateBetween(t *testing.T) {
	now := time.Now()
	prev := AdapterStat{Name: "x", RxBytes: 100, TxBytes: 200, At: now}
	curr := AdapterStat{Name: "x", RxBytes: 1100, TxBytes: 700, At: now.Add(time.Second)}
	rx, tx := RateBetween(prev, curr)
	if rx != 1000 || tx != 500 {
		t.Errorf("rates: rx=%v tx=%v", rx, tx)
	}
}

func TestRateBetween_ZeroTime(t *testing.T) {
	rx, tx := RateBetween(AdapterStat{}, AdapterStat{RxBytes: 100, At: time.Now()})
	if rx != 0 || tx != 0 {
		t.Errorf("zero prev should yield 0 rates, got rx=%v tx=%v", rx, tx)
	}
}

func TestRateBetween_CounterReset(t *testing.T) {
	now := time.Now()
	prev := AdapterStat{RxBytes: 1000, TxBytes: 1000, At: now}
	curr := AdapterStat{RxBytes: 100, TxBytes: 100, At: now.Add(time.Second)}
	rx, tx := RateBetween(prev, curr)
	if rx != 0 || tx != 0 {
		t.Errorf("counter wrap should yield 0, got rx=%v tx=%v", rx, tx)
	}
}

func TestRateBetween_SameInstant(t *testing.T) {
	now := time.Now()
	prev := AdapterStat{RxBytes: 100, At: now}
	curr := AdapterStat{RxBytes: 200, At: now}
	rx, tx := RateBetween(prev, curr)
	if rx != 0 || tx != 0 {
		t.Errorf("dt=0 should yield 0, got rx=%v tx=%v", rx, tx)
	}
}

// TestNativeAdapterStats_NoEmptyNames exercises the production path through
// AdapterStatistics() and asserts the empty-Alias filter holds. Cross-platform:
// on non-Windows the IfTable2 stub returns ErrUnsupported and the loop is empty,
// which still satisfies the invariant.
func TestNativeAdapterStats_NoEmptyNames(t *testing.T) {
	stats := AdapterStatistics()
	for i, s := range stats {
		if s.Name == "" {
			t.Errorf("stats[%d] has empty Name; nativeAdapterStats should skip", i)
		}
	}
}
