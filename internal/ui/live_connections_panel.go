package ui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"singbox-watchdog/internal/probe"
)

// liveConnectionsPanelLimit caps the number of grouped destination rows
// rendered. Twelve keeps the panel visually compact (12 rows + 1 reserved
// tail line for the "+N more" indicator) so the Connections tab also fits
// the system-proxy / routing-rules / DNS-policy panels above the fold.
const liveConnectionsPanelLimit = 12

// renderLiveConnectionsPanel renders top-N active destinations from sing-box's
// clash_api /connections endpoint, GROUPED by host. Each row shows host
// + connection count + dominant process/outbound + summed upload/download
// bytes. Falls back to a placeholder when clash_api is disabled or the
// snapshot has not landed yet so the Connections tab keeps a stable layout.
func (m model) renderLiveConnectionsPanel(width int) string {
	const title = " Live connections "
	if m.clashClient == nil {
		body := dimStyle.Render("clash_api disabled or not configured — set clash_api.enabled: true to see live connections.")
		return boxed(title, body, borderDim, width)
	}
	if m.clashSnapshotAt.IsZero() {
		body := dimStyle.Render("Reading sing-box clash_api /connections...")
		return boxed(title, body, borderDim, width)
	}
	if msg := m.clashSnapshot.Err; msg != "" {
		body := lvlWarnStyle.Render("clash_api unreachable: " + truncateTail(msg, maxInt(16, width-26)))
		return boxed(title, body, borderWarn, width)
	}
	groups := liveConnectionGroups(m.clashSnapshot, liveConnectionsPanelLimit)
	if len(groups) == 0 {
		body := dimStyle.Render("No active connections through sing-box right now.")
		return boxed(title, body, borderDim, width)
	}

	// Allocate from the actual inner width. On narrow terminals the second
	// line carries process, outbound and byte totals instead of losing DOWN.
	withRule := width >= 140
	compact := width < 100
	hostW := width - 4 - 16 - 6 - 18 - 11 - 11
	if withRule {
		hostW -= 25
	}
	var b strings.Builder
	if compact {
		b.WriteString(headerStyle.Render("HOST / CONNECTIONS"))
	} else {
		header := padRight("HOST", hostW) + padRight("COUNT", 6) + padRight("PROCESS", 16) +
			padRight("OUTBOUND", 18) + padRight("SENT", 11) + padRight("RECEIVED", 11)
		if withRule {
			header += "RULE"
		}
		b.WriteString(headerStyle.Render(header))
	}
	b.WriteString("\n")

	for _, g := range groups {
		proc := valueOrDash(g.Process)
		ob := valueOrDash(g.Outbound)
		cnt := strconv.Itoa(g.Count)
		up, down := formatTransferBytes(g.TotalUp), formatTransferBytes(g.TotalDown)
		if compact {
			count := "  [" + cnt + " conn]"
			b.WriteString(truncateTail(g.Host, maxInt(1, width-4-len(count))) + count + "\n")
			nameW := maxInt(6, (width-4-38)/2)
			b.WriteString("  " + truncateTail(proc, nameW) + " > " + truncateTail(ob, nameW) +
				"  sent " + up + "  recv " + down)
		} else {
			b.WriteString(padRight(truncateTail(g.Host, hostW-1), hostW) + padRight(truncateTail(cnt, 5), 6) +
				padRight(truncateTail(proc, 15), 16) + padRight(truncateTail(ob, 17), 18) +
				padRight(up, 11) + padRight(down, 11))
			if withRule {
				b.WriteString(truncateTail(valueOrDash(g.Rule), 25))
			}
		}
		b.WriteString("\n")
	}

	// Reserved tail line: always rendered so the panel's vertical footprint
	// stays constant (12 rows + 1 footer). Carries the "+N more" overflow
	// hint when there are connections beyond what fits in the limit;
	// otherwise renders a dim "all N shown" tag so the line is never blank.
	dropped := liveConnectionsDroppedCount(m.clashSnapshot, groups)
	b.WriteString(dimStyle.Render(formatLiveConnectionsTail(dropped, len(m.clashSnapshot.Connections)) + " | byte totals, grouped by host"))

	return boxed(title, strings.TrimRight(b.String(), "\n"), borderDim, width)
}

func formatTransferBytes(total uint64) string {
	if total < 1024 {
		return fmt.Sprintf("%d B", total)
	}
	value := float64(total)
	for _, unit := range []string{"KiB", "MiB", "GiB", "TiB", "PiB", "EiB"} {
		value /= 1024
		if value < 1024 || unit == "EiB" {
			return fmt.Sprintf("%.1f %s", value, unit)
		}
	}
	return "0 B"
}

// liveConnectionGroup is the aggregate produced by liveConnectionGroups —
// one row per destination host, summing bytes from every connection that
// shared that host. Process / Outbound / Rule are the values from the
// FIRST connection in the group (or the most-recent if we ever switch to
// time-ordered grouping); a single host overwhelmingly carries one process
// and one outbound in practice, so picking-first is good enough.
type liveConnectionGroup struct {
	Host      string
	Process   string
	Outbound  string
	Rule      string
	Count     int
	TotalUp   uint64
	TotalDown uint64
}

// liveConnectionGroups groups snapshot connections by host (case-folded so
// "API.example.com" and "api.example.com" land in the same bucket), sums
// upload + download bytes, counts connections, and returns the top-`limit`
// groups sorted by count DESC, then by total traffic DESC.
//
// Pre-fix the panel showed every connection as its own row — opening a
// page over HTTP/2 with parallel streams or a noisy HTTPS keep-alive pool
// could fill the entire panel with rows pointing at the same host.
// Grouping reveals "20 connections to api.anthropic.com" as a single line.
func liveConnectionGroups(snap probe.ClashSnapshot, limit int) []liveConnectionGroup {
	if len(snap.Connections) == 0 {
		return nil
	}
	groups := make(map[string]*liveConnectionGroup, len(snap.Connections))
	order := make([]string, 0, len(snap.Connections))
	for _, c := range snap.Connections {
		host := connectionHostLabel(c)
		key := strings.ToLower(host)
		g, ok := groups[key]
		if !ok {
			g = &liveConnectionGroup{
				Host:     host,
				Process:  c.Process,
				Outbound: c.Outbound(),
				Rule:     connectionRuleLabel(c),
			}
			groups[key] = g
			order = append(order, key)
		}
		g.Count++
		g.TotalUp += c.Upload
		g.TotalDown += c.Download
		// Prefer a non-empty Process from any later connection in the group
		// — sing-box's metadata.processPath is occasionally absent on the
		// first observation while the kernel is still populating it.
		if g.Process == "" && c.Process != "" {
			g.Process = c.Process
		}
		// Same fallback for Rule: very first connection in a burst can land
		// before sing-box's route engine has attached the rule tag.
		if g.Rule == "" {
			if rl := connectionRuleLabel(c); rl != "" {
				g.Rule = rl
			}
		}
	}
	out := make([]liveConnectionGroup, 0, len(order))
	for _, key := range order {
		out = append(out, *groups[key])
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		ti := out[i].TotalUp + out[i].TotalDown
		tj := out[j].TotalUp + out[j].TotalDown
		return ti > tj
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// liveConnectionsDroppedCount reports how many connections (not destination
// hosts) are still active beyond what the rendered groups account for.
// Used for the "+ N more connections" tail line.
func liveConnectionsDroppedCount(snap probe.ClashSnapshot, shown []liveConnectionGroup) int {
	total := 0
	for _, g := range shown {
		total += g.Count
	}
	dropped := len(snap.Connections) - total
	if dropped < 0 {
		return 0
	}
	return dropped
}

// formatLiveConnectionsTail produces the reserved-row text under the
// connections table. Always non-empty (so the panel keeps a fixed-height
// footprint of limit+1 lines): "+N more connections" on overflow, "all N
// connections shown" otherwise, or "no active connections" when empty.
func formatLiveConnectionsTail(dropped, totalConnections int) string {
	if dropped > 0 {
		return formatExtraConnectionsLine(dropped)
	}
	if totalConnections == 0 {
		return "no active connections"
	}
	if totalConnections == 1 {
		return "1 connection shown"
	}
	return "all " + strconv.Itoa(totalConnections) + " connections shown"
}

// connectionHostLabel prefers the SNI/Host metadata over the destination
// IP because SNI is what the user thinks of when triaging "who's talking".
// Falls back to IP:port when host is empty.
func connectionHostLabel(c probe.ClashConn) string {
	if c.Host != "" {
		if c.DstPort != "" {
			return c.Host + ":" + c.DstPort
		}
		return c.Host
	}
	if c.DstIP != "" && c.DstPort != "" {
		return c.DstIP + ":" + c.DstPort
	}
	return c.DstIP
}

// connectionRuleLabel prefers the human RulePayload (e.g. ".cloudflare.com")
// over the raw rule type ("domain_suffix") since the payload is the actual
// match expression. Falls back to rule type alone.
func connectionRuleLabel(c probe.ClashConn) string {
	switch {
	case c.RulePayload != "":
		return c.RulePayload
	case c.Rule != "":
		return c.Rule
	default:
		return ""
	}
}

func formatExtraConnectionsLine(n int) string {
	if n == 1 {
		return "+ 1 more connection"
	}
	return "+ " + intStr(n) + " more connections"
}

// intStr is a tiny local helper so this file does not pull strconv just for
// the one call site; mirrors the pattern used in internal/discover.
func intStr(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
