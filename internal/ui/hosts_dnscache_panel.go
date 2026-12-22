package ui

import (
	"strings"
)

const (
	hostsPanelLimit    = 20
	dnsCachePanelLimit = 20

	// Local-DNS-entries table column widths (fixed from value domain).
	ldnsKindW  = 6  // "hosts" / "cache"
	ldnsNameW  = 28 // hostname / cached name
	ldnsValueW = 22 // IP / cached data (+rrtype)
)

// renderHostsDNSCachePanel folds the hosts-file and DNS-cache snapshots into
// ONE "Local DNS entries" table keyed by KIND. Both describe what Windows
// resolves locally before sing-box sees the query — a hosts entry overrides
// DNS, and a stale cache entry can keep pointing at a pre-VPN IP after a
// profile switch — so they answer one question in one aligned table.
func (m model) renderHostsDNSCachePanel(width int) string {
	const title = " Local DNS entries (hosts + cache) "
	if m.transparencyAt.IsZero() && !m.transparencyBusy {
		return boxed(title, dimStyle.Render("Reading hosts file and DNS resolver cache..."), borderDim, width)
	}
	detailW := maxInt(8, width-4-ldnsKindW-ldnsNameW-ldnsValueW)
	lines := []string{headerStyle.Render(
		padRight("KIND", ldnsKindW) + padRight("NAME", ldnsNameW) + padRight("VALUE", ldnsValueW) + "DETAIL")}

	hosts := m.hostsEntries
	cache := m.dnsCacheEntries
	if len(hosts) == 0 && len(cache) == 0 {
		lines = append(lines, dimStyle.Render("No user hosts entries; DNS resolver cache empty (Windows DNS Client disabled or recently flushed)."))
		return boxed(title, strings.Join(lines, "\n"), borderDim, width)
	}

	shownH := hosts
	if len(shownH) > hostsPanelLimit {
		shownH = shownH[:hostsPanelLimit]
	}
	for _, e := range shownH {
		lines = append(lines,
			padRight("hosts", ldnsKindW)+
				padRight(truncateTail(strings.Join(e.Hostnames, ", "), ldnsNameW-1), ldnsNameW)+
				padRight(truncateTail(e.IP, ldnsValueW-1), ldnsValueW)+
				dimStyle.Render(truncateTail(valueOrDash(e.Comment), detailW)))
	}
	if extra := len(hosts) - len(shownH); extra > 0 {
		lines = append(lines, dimStyle.Render("+ "+intStr(extra)+" more hosts entries"))
	}

	shownC := cache
	if len(shownC) > dnsCachePanelLimit {
		shownC = shownC[:dnsCachePanelLimit]
	}
	for _, e := range shownC {
		typ := e.Type
		if typ == "" {
			typ = "?"
		}
		lines = append(lines,
			padRight("cache", ldnsKindW)+
				padRight(truncateTail(e.Name, ldnsNameW-1), ldnsNameW)+
				padRight(truncateTail(e.Data+" ("+typ+")", ldnsValueW-1), ldnsValueW)+
				dimStyle.Render(truncateTail("TTL "+intStr(e.TTL)+"s", detailW)))
	}
	if extra := len(cache) - len(shownC); extra > 0 {
		lines = append(lines, dimStyle.Render("+ "+intStr(extra)+" more cache entries"))
	}
	return boxed(title, strings.Join(lines, "\n"), borderDim, width)
}
