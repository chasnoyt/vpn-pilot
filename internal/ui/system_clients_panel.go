package ui

import (
	"sort"
	"strings"

	"github.com/charmbracelet/x/ansi"

	"singbox-watchdog/internal/config"
)

func (m model) shouldRenderSystemClients() bool {
	return m.systemScanBusy || !m.systemClientsAt.IsZero() || len(m.systemClients) > 0
}

func (m model) systemClientsRenderedLines() int {
	if len(m.systemClients) == 0 {
		return 1
	}
	return len(m.systemClients) + 1
}

func (m model) renderSystemClientsBox(width int) string {
	body := m.renderSystemClientsBody(width)
	title := " System VPN clients "
	if !m.systemClientsAt.IsZero() {
		title = " System VPN clients — " + m.systemClientsAt.Format("15:04") + " "
	}
	color := borderDim
	if m.anySystemClientRunning() {
		color = borderOK
	}
	if width < 60 {
		return strings.TrimSpace(title) + "\n" + body
	}
	return boxed(title, body, color, width)
}

// system-clients table column widths (fixed from value domain; no width
// breakpoints — one stable table at every size). PILOT carries the config-name
// mapping (which config.yaml client(s) a discovered client maps to, or "—" for
// unmanaged) as a column rather than a wrapped sub-line.
const (
	scStateW  = 13 // "● configured"
	scClientW = 18
	scTypeW   = 8
	scRunByW  = 15 // "user+watchdog"
	scPilotW  = 20 // "ac-corp,anyconnect" (+pad)
)

func (m model) renderSystemClientsBody(width int) string {
	if len(m.systemClients) == 0 {
		if m.systemScanBusy {
			return dimStyle.Render("Scanning VPN adapters, proxy ports, and known client binaries...")
		}
		return dimStyle.Render("No known VPN clients detected yet.")
	}

	sigW := maxInt(12, width-4-scStateW-scClientW-scTypeW-scRunByW-scPilotW)
	var b strings.Builder
	b.WriteString(headerStyle.Render(
		padRight("STATE", scStateW) + padRight("CLIENT", scClientW) +
			padRight("TYPE", scTypeW) + padRight("RUN_BY", scRunByW) +
			padRight("PILOT", scPilotW) + "SIGNAL"))
	b.WriteString("\n")

	for _, r := range m.sortedSystemClients() {
		status := m.systemClientDisplayStatus(r)
		// Pilot-managed vs unmanaged is carried by row prominence, not a column
		// or a sub-line: an unmanaged client (no config mapping) renders with a
		// hollow ○ state dot in the MUTED status color and the rest of the row
		// dark-grey, so it reads as background while its running/present state
		// stays legible at a glance. Managed rows keep full brightness.
		managed := len(r.ConfigNames) > 0
		dot, label := systemClientStateStyle(status, managed)
		nameStyle := clientNameStyle(r.Color)
		if !managed {
			nameStyle = dimStyle
		}
		signal := m.systemClientSignal(r, status)
		if signal == "" {
			signal = "—"
		}
		fields := padRight(truncateTail(systemClientFieldValue(r.Type), scTypeW-1), scTypeW) +
			padRight(truncateTail(systemClientFieldValue(r.RunBy), scRunByW-1), scRunByW) +
			padRight(truncateTail(m.systemClientPilotColumn(r), scPilotW-1), scPilotW)
		if !managed {
			fields = dimStyle.Render(fields)
		}
		b.WriteString(
			padRight(dot+" "+label, scStateW) +
				nameStyle.Render(padRight(truncateMiddle(r.Name, scClientW-1), scClientW)) +
				fields +
				dimStyle.Render(truncateTail(signal, sigW)))
		b.WriteString("\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

// sortedSystemClients orders the discovered clients for display: pilot-managed
// clients first (control), then by live status within each group (closest-to-
// running on top — the display status, so a proxy whose runtime watcher is up
// ranks with running), then by name for a stable tie-break. Returns a sorted
// copy; the underlying m.systemClients slice is left untouched.
func (m model) sortedSystemClients() []systemClientRow {
	rows := append([]systemClientRow(nil), m.systemClients...)
	sort.SliceStable(rows, func(i, j int) bool {
		mi, mj := len(rows[i].ConfigNames) > 0, len(rows[j].ConfigNames) > 0
		if mi != mj {
			return mi // pilot-managed before unmanaged
		}
		si, sj := m.systemClientDisplayStatus(rows[i]), m.systemClientDisplayStatus(rows[j])
		if si != sj {
			return si > sj // Running(5) .. Missing(1) — closer to running is higher
		}
		return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name)
	})
	return rows
}

func (m model) systemClientDisplayStatus(r systemClientRow) systemClientStatus {
	if r.Status == systemClientRunning {
		return r.Status
	}
	// Runtime-state override applies ONLY to proxy kinds. For proxy clients
	// (Karing SOCKS port 3067, etc.) the port-discovery loop can momentarily
	// miss a freshly-bound listener — the activator's running state is then
	// the most current source of truth and should override discovery.
	//
	// For tunnel kinds the adapter Up state IS authoritative — discovery
	// reads the same OS surface (net.Interfaces / winnet.IfTable2) as the
	// activator's adapter_watcher, so a "discovery lag" cannot exist. Worse,
	// stateIsHealthy treats events.Starting (iota = 0 = Go zero value of
	// events.Kind) as healthy. A ConfigName that has never been emitted at
	// all therefore returns the zero clientState and pre-fix promoted
	// Cisco/OpenVPN rows to "running" even when their adapter was visibly
	// Down. Mirrors the B86 tunnel-port gate in rowFromPreset.
	if r.Type != config.TypeProxy {
		return r.Status
	}
	for _, name := range r.ConfigNames {
		if stateIsHealthy(m.clientState[name].kind) {
			return systemClientRunning
		}
	}
	return r.Status
}

func (m model) systemClientSignal(r systemClientRow, status systemClientStatus) string {
	signals := append([]string(nil), r.Signals...)
	if status == systemClientRunning && r.Status != systemClientRunning {
		for _, name := range r.ConfigNames {
			if stateIsHealthy(m.clientState[name].kind) {
				signals = append([]string{"runtime watcher up"}, signals...)
				break
			}
		}
	}
	return strings.Join(compactSignals(signals), "; ")
}

func systemClientFieldValue(value string) string {
	value = strings.ReplaceAll(strings.TrimSpace(value), ",", "+")
	if value == "" {
		return "—"
	}
	return value
}

// systemClientPilotColumn is the PILOT column value: which config.yaml client(s)
// a discovered client maps to. "—" for an unmanaged client (not in config); the
// active config name(s) when it maps into the current profile; the config
// name(s) plus " (off)" when it is configured but not in the active profile.
func (m model) systemClientPilotColumn(r systemClientRow) string {
	if len(r.ConfigNames) == 0 {
		return "—"
	}
	active := make(map[string]bool, len(m.clients))
	for _, c := range m.clients {
		active[c.Name] = true
	}
	var activeNames, inactiveNames []string
	for _, name := range r.ConfigNames {
		if active[name] {
			activeNames = append(activeNames, name)
		} else {
			inactiveNames = append(inactiveNames, name)
		}
	}
	if len(activeNames) > 0 {
		return strings.Join(activeNames, ",")
	}
	return strings.Join(inactiveNames, ",") + " (off)"
}

// systemClientStateStyle renders the state dot + label. managed=false swaps to
// the muted status palette and a hollow ○ dot, so "unmanaged" survives
// colorblind viewing and monochrome logs (glyph, not color-only) while the
// status semantics (green=running, yellow=present, ...) stay readable.
func systemClientStateStyle(st systemClientStatus, managed bool) (string, string) {
	dot := "●"
	okS, warnS, infoS, errS := stStyleOK, stStyleWarn, lvlInfoStyle, stStyleErr
	if !managed {
		dot = "○"
		okS, warnS, infoS, errS = stStyleOKMuted, stStyleWarnMuted, lvlInfoMuted, stStyleErrMuted
	}
	switch st {
	case systemClientRunning:
		return okS.Render(dot), okS.Render("running")
	case systemClientPresent:
		return warnS.Render(dot), warnS.Render("present")
	case systemClientInstalled:
		return infoS.Render(dot), infoS.Render("installed")
	case systemClientConfigured:
		return dimStyle.Render(dot), dimStyle.Render("configured")
	case systemClientMissing:
		return errS.Render(dot), errS.Render("missing")
	default:
		return dimStyle.Render(dot), dimStyle.Render("unknown")
	}
}

func (m model) anySystemClientRunning() bool {
	for _, r := range m.systemClients {
		if m.systemClientDisplayStatus(r) == systemClientRunning {
			return true
		}
	}
	return false
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func clampIndex(idx, length int) int {
	if length <= 0 {
		return 0
	}
	if idx < 0 {
		return 0
	}
	if idx >= length {
		return length - 1
	}
	return idx
}

func firstLine(s string) string {
	if before, _, ok := strings.Cut(s, "\n"); ok {
		return before
	}
	return s
}

func truncateTail(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if ansi.StringWidth(s) <= width {
		return s
	}
	if width <= 3 {
		return ansi.Truncate(s, width, "")
	}
	return ansi.Truncate(s, width, "...")
}
