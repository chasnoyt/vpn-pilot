package ui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"singbox-watchdog/internal/events"
)

// egressFailuresLimit caps rendered per-host rows in the egress-failures panel.
const egressFailuresLimit = 8

// Egress-failures table column widths (fixed from value domain).
const (
	efHostW  = 30 // destination host or host:port
	efViaW   = 12 // responsible underlay client or ":port"
	efCauseW = 14 // underlay-down | timeout | refused | no-egress | other
)

// renderEgressFailures shows recent OUTBOUND failures grouped by destination
// host -- the symptom an app like git/apt/a browser sees as "can't connect".
// The break is DOWNSTREAM of sing-box (routing worked; the egress hop or the
// destination did not answer), so each row names the host, why it failed, and
// the underlay client responsible when known. Data rides EgressFailureChecked
// snapshots aggregated in the sing-box log-filter pipeline.
func (m model) renderEgressFailures(width int) string {
	const title = " Recent egress failures (apps that could not reach the internet) "
	stats := m.egressFailures
	if len(stats) == 0 {
		body := stStyleOK.Render("No outbound failures observed.")
		return boxed(title, body, borderDim, width)
	}
	sorted := append([]events.EgressFailureStat(nil), stats...)
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Count != sorted[j].Count {
			return sorted[i].Count > sorted[j].Count
		}
		return sorted[i].Last.After(sorted[j].Last)
	})
	total := 0
	for _, s := range sorted {
		total += s.Count
	}
	lines := []string{headerStyle.Render(
		padRight("HOST", efHostW) + padRight("VIA", efViaW) + padRight("CAUSE", efCauseW) +
			padRight("HITS", 6) + padRight("LAST", 10) + "OVER")}
	shown := sorted
	extra := 0
	if len(shown) > egressFailuresLimit {
		extra = len(shown) - egressFailuresLimit
		shown = shown[:egressFailuresLimit]
	}
	for _, s := range shown {
		lines = append(lines,
			padRight(truncateTail(s.Host, efHostW-1), efHostW)+
				padRight(truncateTail(valueOrDash(s.Via), efViaW-1), efViaW)+
				egressCauseCell(s.Cause)+
				padRight(hitCount(s.Count), 6)+
				padRight(s.Last.Format("15:04:05"), 10)+
				handshakeSpan(s.First, s.Last))
	}
	if extra > 0 {
		lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more host(s)", extra)))
	}
	lines = append(lines, "", dimStyle.Render(fmt.Sprintf(
		"%d failure(s) to %d host(s) in last 10m — routing OK, break is downstream. Resets on sing-box restart.",
		total, len(stats))))
	return boxed(title, strings.Join(lines, "\n"), borderWarn, width)
}

// hitCount fits the six-column HITS cell of the failure panels, gap included.
func hitCount(n int) string {
	if n < 100_000 {
		return strconv.Itoa(n)
	}
	return strconv.Itoa(n/1000) + "k"
}

// egressCauseCell renders the CAUSE column padded to efCauseW, coloured by
// severity: a dead underlay hop / no egress is red (hard down), a timeout or
// refused is yellow (transient or port-level), anything else dim.
func egressCauseCell(cause string) string {
	text := padRight(truncateTail(valueOrDash(cause), efCauseW-1), efCauseW)
	switch cause {
	case "underlay-down", "no-egress":
		return lvlErrStyle.Render(text)
	case "timeout", "refused":
		return lvlWarnStyle.Render(text)
	default:
		return dimStyle.Render(text)
	}
}
