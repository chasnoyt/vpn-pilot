package ui

import (
	"fmt"
	"strings"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/probe"
)

// renderStackFlow draws the Live-path diagram: for a fixed top-N set of
// hosts (gstatic / github / yandex / + any corporate domains pulled from
// the user's routing rules) it shows the predicted DNS rule, route rule,
// outbound, and client-bind surface side-by-side, plus a one-line
// sysproxy summary so the user can answer "if I open chrome and type
// gstatic.com, what happens?" without firing a real request.
//
// Two layouts:
//   - wide  (>=100 cols): table with HOST | DNS | ROUTE | OUT columns;
//   - narrow (<100 cols): per-host stanza with three indented lines.
//
// All data is derived from probe.PredictPath (network-free) plus the
// transparency snapshot (m.sysProxy, m.hostsEntries). The panel never
// fires a probe — it explains config; for live behaviour the user opens
// Trace URL.
func (m model) renderStackFlow(width int) string {
	const title = " Stack flow — Live path "
	if m.cfg == nil {
		return boxed(title, dimStyle.Render("Configuration not loaded."), borderDim, width)
	}
	if m.cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		body := lvlWarnStyle.Render("manual config mode") + "\n" +
			dimStyle.Render(truncateTail("supervisor does not interpret YAML routing; predict path is not available", maxInt(12, width-4)))
		return boxed(title, body, borderWarn, width)
	}

	innerW := maxInt(20, width-4)
	hosts := stackFlowHosts(m.cfg)
	preds := make([]probe.PredictedPath, len(hosts))
	for i, h := range hosts {
		preds[i] = probe.PredictPath(m.cfg, m.activeProfile, h)
	}

	var lines []string
	lines = append(lines, stackFlowSummaryLine(m, innerW))
	lines = append(lines, "")
	if width >= 100 {
		lines = append(lines, stackFlowWideRows(preds, m.hostsEntries, innerW)...)
	} else {
		lines = append(lines, stackFlowCompactRows(preds, m.hostsEntries, innerW)...)
	}
	lines = append(lines, "")
	lines = append(lines, dimStyle.Render(truncateTail(
		"Static prediction from YAML — open Trace URL to verify with a live probe.",
		innerW)))

	return boxed(title, strings.Join(lines, "\n"), borderOK, width)
}

// stackFlowHosts returns canonical hot-path hosts plus any unique
// domain_suffix anchors mined from the user's routing rules (so a user
// who routes "*.intra.acme" through corp gets that path on the diagram).
func stackFlowHosts(cfg *config.Config) []string {
	hosts := append([]string{}, probe.HotPathHosts()...)
	seen := map[string]bool{}
	for _, h := range hosts {
		seen[h] = true
	}
	if cfg == nil {
		return hosts
	}
	const corporateExtras = 2
	added := 0
	for _, rule := range cfg.Routing.Rules {
		if added >= corporateExtras {
			break
		}
		for _, suffix := range rule.Match.DomainSuffix {
			s := strings.Trim(strings.ToLower(strings.TrimSpace(suffix)), ".")
			s = strings.TrimPrefix(s, "*.")
			if s == "" || !strings.Contains(s, ".") {
				continue
			}
			if hostMatchesAny(s, hosts) {
				continue
			}
			if seen[s] {
				continue
			}
			seen[s] = true
			hosts = append(hosts, s)
			added++
			break
		}
	}
	return hosts
}

func hostMatchesAny(suffix string, hosts []string) bool {
	suffix = strings.Trim(strings.ToLower(suffix), ".")
	for _, h := range hosts {
		h = strings.Trim(strings.ToLower(h), ".")
		if h == suffix || strings.HasSuffix(h, "."+suffix) {
			return true
		}
	}
	return false
}

func stackFlowSummaryLine(m model, innerW int) string {
	parts := []string{}
	if m.activeProfile != "" {
		parts = append(parts, "profile="+m.activeProfile)
	}
	if m.transparencyAt.IsZero() {
		parts = append(parts, dimStyle.Render("sysproxy: scanning..."))
		return truncateTail(strings.Join(parts, "  "), innerW)
	}
	bypass := detectSysProxyBypass(m.cfg, m.activeProfile, m.sysProxy)
	if len(bypass) == 0 {
		parts = append(parts, stStyleOK.Render("sysproxy: clean"))
	} else {
		labels := make([]string, 0, len(bypass))
		for _, b := range bypass {
			labels = append(labels, b.source)
		}
		parts = append(parts, lvlWarnStyle.Render("sysproxy: bypass via "+strings.Join(labels, ", ")))
	}
	return truncateTail(strings.Join(parts, "  "), innerW)
}

// stackFlowWideRows builds the table layout: one row per host with
// HOST | DNS | ROUTE | OUT columns. Column widths are derived from
// innerW so the table fills available space without wrapping.
func stackFlowWideRows(preds []probe.PredictedPath, hostsEntries []discover.HostsEntry, innerW int) []string {
	// OUT carries a hard-to-truncate "<client> · proxy 127.0.0.1:<port>"
	// label, so reserve it first; then split the rest among HOST/DNS/ROUTE.
	colOut := minInt(36, maxInt(30, innerW/4))
	remaining := maxInt(20, innerW-colOut-3)
	colHost := minInt(28, maxInt(14, remaining/4))
	colDNS := maxInt(16, (remaining-colHost)/2)
	colRoute := maxInt(16, remaining-colHost-colDNS)

	rows := []string{
		headerStyle.Render(
			padRight("HOST", colHost) + " " +
				padRight("DNS", colDNS) + " " +
				padRight("ROUTE", colRoute) + " " +
				"OUT"),
	}
	for _, p := range preds {
		rows = append(rows,
			padRight(truncateTail(stackFlowHostLabel(p, hostsEntries), colHost-1), colHost)+" "+
				padRight(truncateTail(stackFlowDNSCell(p), colDNS-1), colDNS)+" "+
				padRight(truncateTail(stackFlowRouteCell(p), colRoute-1), colRoute)+" "+
				truncateTail(stackFlowOutCell(p), colOut))
		if note := stackFlowHostsOverrideNote(p.Host, hostsEntries); note != "" {
			rows = append(rows, "  "+lvlWarnStyle.Render(truncateTail(note, innerW-2)))
		}
	}
	return rows
}

func stackFlowCompactRows(preds []probe.PredictedPath, hostsEntries []discover.HostsEntry, innerW int) []string {
	rows := []string{}
	for i, p := range preds {
		if i > 0 {
			rows = append(rows, "")
		}
		rows = append(rows, headerStyle.Render(truncateTail(stackFlowHostLabel(p, hostsEntries), innerW)))
		if note := stackFlowHostsOverrideNote(p.Host, hostsEntries); note != "" {
			rows = append(rows, "  "+lvlWarnStyle.Render(truncateTail(note, innerW-2)))
		}
		rows = append(rows, "  DNS:   "+truncateTail(stackFlowDNSCell(p), maxInt(8, innerW-9)))
		rows = append(rows, "  Route: "+truncateTail(stackFlowRouteCell(p), maxInt(8, innerW-9)))
		rows = append(rows, "  Out:   "+truncateTail(stackFlowOutCell(p), maxInt(8, innerW-9)))
	}
	return rows
}

func stackFlowHostLabel(p probe.PredictedPath, hostsEntries []discover.HostsEntry) string {
	if note := stackFlowHostsOverrideNote(p.Host, hostsEntries); note != "" {
		return "! " + p.Host
	}
	return p.Host
}

func stackFlowDNSCell(p probe.PredictedPath) string {
	server := p.DNSServer
	if server == "" {
		server = "—"
	}
	via := p.DNSDetour
	if via == "" {
		via = "?"
	}
	if p.DNSRuleIdx >= 0 {
		head := fmt.Sprintf("[#%d] %s", p.DNSRuleIdx+1, server)
		if via != "?" {
			head += " (" + via + ")"
		}
		return head
	}
	return fmt.Sprintf("default → %s (%s)", server, via)
}

func stackFlowRouteCell(p probe.PredictedPath) string {
	human := humanOutboundForFlow(p.Outbound)
	if p.Outbound == "block" {
		return lvlErrStyle.Render("BLOCK")
	}
	if p.RouteRuleIdx >= 0 {
		match := routeMatchSummary(p.RouteRule.Match)
		return fmt.Sprintf("[#%d] %s → %s", p.RouteRuleIdx+1, match, human)
	}
	if strings.Contains(p.RouteDetail, "fallback") {
		return dimStyle.Render("default fallback → " + human)
	}
	return "routing.default → " + human
}

func stackFlowOutCell(p probe.PredictedPath) string {
	switch {
	case p.Outbound == "block":
		return lvlErrStyle.Render("blocked")
	case p.Outbound == "direct":
		return "direct (no client)"
	case p.ClientType == config.TypeProxy && p.ClientPort > 0:
		return fmt.Sprintf("%s · proxy 127.0.0.1:%d", p.Client, p.ClientPort)
	case p.ClientType == config.TypeTunnel && p.Adapter != "":
		return fmt.Sprintf("%s · tunnel %q", p.Client, p.Adapter)
	case p.Client != "":
		return lvlWarnStyle.Render(p.Client + " (config incomplete)")
	default:
		return dimStyle.Render(p.Outbound)
	}
}

func humanOutboundForFlow(out string) string {
	switch out {
	case "", "direct":
		return "direct"
	case "block":
		return "block"
	}
	return strings.TrimPrefix(out, "via:")
}

// stackFlowHostsOverrideNote returns a non-empty caveat when the user's
// hosts file (excluding localhost-only entries) overrides the requested
// host. The transparency snapshot already filters trivial localhost
// entries, so any match here is meaningful.
func stackFlowHostsOverrideNote(host string, entries []discover.HostsEntry) string {
	host = strings.Trim(strings.ToLower(host), ".")
	for _, e := range entries {
		for _, name := range e.Hostnames {
			n := strings.Trim(strings.ToLower(name), ".")
			if n == host {
				return "hosts file overrides " + host + " → " + e.IP + " before sing-box DNS"
			}
		}
	}
	return ""
}
