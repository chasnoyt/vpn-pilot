package discover

import (
	"strings"
	"time"

	"singbox-watchdog/internal/winnet"
)

// AdapterStat is one row of per-adapter byte counters. RxBytes / TxBytes are
// cumulative since the adapter (or the OS) was last reset; rate is computed
// by callers as a delta between two samples taken N seconds apart.
//
// At is set by AdapterStatistics() so callers don't need to keep a parallel
// timestamp ring.
type AdapterStat struct {
	Name    string
	RxBytes uint64
	TxBytes uint64
	At      time.Time
}

// adapterStatsFn is the test seam. Production wires nativeAdapterStats
// (iphlpapi!GetIfTable2 via internal/winnet); tests substitute closures.
var adapterStatsFn = nativeAdapterStats

// AdapterStatistics returns one row per network adapter with cumulative
// byte counters. Best-effort: a syscall failure (non-Windows stub, kernel
// error) returns nil with no error so callers can degrade silently.
func AdapterStatistics() []AdapterStat {
	stats, err := adapterStatsFn()
	if err != nil {
		return nil
	}
	now := time.Now()
	for i := range stats {
		stats[i].At = now
	}
	return stats
}

// nativeAdapterStats reads IF_TABLE2 via winnet (iphlpapi!GetIfTable2) and
// projects the watchdog-relevant fields. Per-call cost is ~100µs and never
// touches WmiPrvSE — the syscall queries NDIS state in-process.
func nativeAdapterStats() ([]AdapterStat, error) {
	rows, err := winnet.IfTable2()
	if err != nil {
		return nil, err
	}
	out := make([]AdapterStat, 0, len(rows))
	for _, r := range rows {
		name := strings.TrimSpace(r.Alias)
		if name == "" {
			continue
		}
		out = append(out, AdapterStat{
			Name:    name,
			RxBytes: r.InOctets,
			TxBytes: r.OutOctets,
		})
	}
	return out, nil
}

// FindStat looks up one adapter's last sample by case-insensitive name match.
// Useful for header bandwidth aggregation and per-client lookup.
func FindStat(stats []AdapterStat, name string) (AdapterStat, bool) {
	if name == "" {
		return AdapterStat{}, false
	}
	for _, s := range stats {
		if strings.EqualFold(s.Name, name) {
			return s, true
		}
	}
	return AdapterStat{}, false
}

// RateBetween computes the byte-per-second receive/transmit delta between two
// samples for the same adapter. Returns 0 if either sample is zero-time, the
// later sample is older, or the counters look like they wrapped/reset (newer
// counter < older counter — possible after adapter restart).
func RateBetween(prev, curr AdapterStat) (rxPerSec, txPerSec float64) {
	if prev.At.IsZero() || curr.At.IsZero() {
		return 0, 0
	}
	dt := curr.At.Sub(prev.At).Seconds()
	if dt <= 0 {
		return 0, 0
	}
	if curr.RxBytes >= prev.RxBytes {
		rxPerSec = float64(curr.RxBytes-prev.RxBytes) / dt
	}
	if curr.TxBytes >= prev.TxBytes {
		txPerSec = float64(curr.TxBytes-prev.TxBytes) / dt
	}
	return rxPerSec, txPerSec
}
