package ui

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"singbox-watchdog/internal/events"
)

// Underlay resource line (Dashboard).
//
// A proxy underlay (Karing, v2rayN, Hiddify...) can hold its local port open
// while its core rots: threads and handles climb for days, then it starts
// refusing upstream connections and every default-routed app blinks. Every
// pilot watcher reads green through that, because they all ask "does the port
// answer?". internal/proxyhealth samples the listener process instead and ships
// the counters here.
//
// The line stays quiet while the underlay is healthy — a dashboard that shouts
// numbers nobody needs trains the user to stop reading it. It appears when the
// core crosses a resource ceiling, when it is visibly climbing, or when the
// underlay is rejecting upstream connections; the exact numbers for every
// underlay are always available in the client inspector.

// underlayGrowthFloor is the "this is climbing, not just busy" rate. A core
// that gains a hundred threads an hour is on a leak trajectory even while its
// absolute count is still under the alert ceiling.
const underlayGrowthFloor = 50.0

// underlayFlapFloor is when repeated listener drop-outs become worth a line.
// Deliberately BELOW proxyhealth's alert threshold (flapBurst = 6 per 6h) so the
// curve is visible on the dashboard before it becomes a finding — a counter that
// only appears after the alert makes every incident look like it started at the
// alert.
const underlayFlapFloor = 3

// underlayLineStat picks the underlay worth a dashboard line: degraded first
// (leaking AND rejecting), then over-threshold, then merely climbing, ties
// broken by thread count. ok=false means every underlay is unremarkable.
func underlayLineStat(stats []events.UnderlayResourceStat) (events.UnderlayResourceStat, bool) {
	worst := events.UnderlayResourceStat{}
	found := false
	for _, s := range stats {
		if underlayScore(s) == 0 {
			continue
		}
		if !found || underlayScore(s) > underlayScore(worst) ||
			(underlayScore(s) == underlayScore(worst) && s.Threads > worst.Threads) {
			worst, found = s, true
		}
	}
	return worst, found
}

// underlayScore ranks how much a reading deserves the single dashboard slot.
// 0 = say nothing.
func underlayScore(s events.UnderlayResourceStat) int {
	switch {
	case s.Degraded:
		return 3
	case s.Over:
		return 2
	case s.Rejects > 0 || s.ThreadsPerHour >= underlayGrowthFloor || s.Flaps >= underlayFlapFloor:
		return 1
	}
	return 0
}

// renderUnderlayHealthLine renders the one-line underlay verdict for the
// Dashboard, or "" when nothing is worth reporting.
func (m model) renderUnderlayHealthLine(width int) string {
	stat, ok := underlayLineStat(m.underlayResources)
	if !ok {
		return ""
	}
	body := underlayHealthLineBody(stat, m.underlayResourcesAt)
	maxW := maxInt(16, width-4)
	switch {
	case stat.Degraded:
		return lvlErrStyle.Render(truncateTail(body, maxW))
	case stat.Over:
		return lvlWarnStyle.Render(truncateTail(body, maxW))
	default:
		return dimStyle.Render(truncateTail(body, maxW))
	}
}

// underlayHealthLineBody is the unstyled text, split out so tests can assert
// content without going through lipgloss.
func underlayHealthLineBody(stat events.UnderlayResourceStat, at time.Time) string {
	var b strings.Builder
	b.WriteString("Underlay " + stat.Client + ": ")
	b.WriteString(fmt.Sprintf("%s threads / %s handles", underlayCount(stat.Threads), underlayCount(stat.Handles)))
	if trend := underlayTrend(stat, at); trend != "" {
		b.WriteString("  · " + trend)
	}
	if stat.Rejects > 0 {
		b.WriteString(fmt.Sprintf("  · %d upstream rejects/5m", stat.Rejects))
	}
	if stat.Flaps > 0 {
		b.WriteString(fmt.Sprintf("  · %d listener flaps/6h", stat.Flaps))
	}
	switch {
	case stat.Degraded:
		b.WriteString("  — DEGRADED: leaking and refusing connections, restart " + stat.Client)
	case stat.Over:
		b.WriteString("  — over leak threshold, restart " + stat.Client + " to reset it")
	case stat.Rejects == 0 && stat.ThreadsPerHour < underlayGrowthFloor && stat.Flaps >= underlayFlapFloor:
		b.WriteString("  — listener keeps dropping out; watch it")
	default:
		b.WriteString("  — climbing; watch it")
	}
	return b.String()
}

// underlayTrend renders the growth rate plus how long it has been observed
// ("+126 thr/h over 41h"). Empty for a flat process.
func underlayTrend(stat events.UnderlayResourceStat, at time.Time) string {
	if stat.ThreadsPerHour < 1 && stat.HandlesPerHour < 1 {
		return ""
	}
	out := fmt.Sprintf("+%.0f thr/h", stat.ThreadsPerHour)
	if stat.HandlesPerHour >= 1 {
		out += fmt.Sprintf(", +%.0f hdl/h", stat.HandlesPerHour)
	}
	if !stat.Since.IsZero() && at.After(stat.Since) {
		out += " over " + underlaySpan(at.Sub(stat.Since))
	}
	return out
}

// underlayCount abbreviates five-figure counters the way an operator reads
// them: 31063 -> "31k", 2665 -> "2665".
func underlayCount(n int) string {
	if n >= 10000 {
		return fmt.Sprintf("%dk", n/1000)
	}
	return fmt.Sprintf("%d", n)
}

func underlaySpan(d time.Duration) string {
	switch {
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
}

// underlayStatFor returns the latest reading for one client, for the client
// inspector (which shows every underlay's numbers regardless of severity).
func (m model) underlayStatFor(client string) (events.UnderlayResourceStat, bool) {
	client = strings.TrimSpace(client)
	if client == "" {
		return events.UnderlayResourceStat{}, false
	}
	for _, s := range m.underlayResources {
		if strings.EqualFold(strings.TrimSpace(s.Client), client) {
			return s, true
		}
	}
	return events.UnderlayResourceStat{}, false
}

// underlayInspectorValue is the client-inspector "core" field: the raw numbers
// plus a one-word verdict, shown for every proxy underlay regardless of level.
func underlayInspectorValue(stat events.UnderlayResourceStat, at time.Time) string {
	verdict := "ok"
	switch {
	case stat.Degraded:
		verdict = "DEGRADED"
	case stat.Over:
		verdict = "leaking"
	case stat.Rejects > 0:
		verdict = "rejecting"
	case stat.ThreadsPerHour >= underlayGrowthFloor:
		verdict = "climbing"
	case stat.Flaps >= underlayFlapFloor:
		verdict = "flapping"
	}
	out := fmt.Sprintf("%d thr / %d hdl (pid %d) %s", stat.Threads, stat.Handles, stat.PID, verdict)
	if trend := underlayTrend(stat, at); trend != "" {
		out += "  " + trend
	}
	if stat.Rejects > 0 {
		out += fmt.Sprintf("  %d rejects/5m", stat.Rejects)
	}
	if stat.Flaps > 0 {
		out += fmt.Sprintf("  %d flaps/6h", stat.Flaps)
	}
	return out
}

// sortedUnderlayStats returns the snapshot in stable client order.
func sortedUnderlayStats(stats []events.UnderlayResourceStat) []events.UnderlayResourceStat {
	out := append([]events.UnderlayResourceStat(nil), stats...)
	sort.Slice(out, func(i, j int) bool { return out[i].Client < out[j].Client })
	return out
}
