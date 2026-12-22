package ui

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
)

// renderSysProxyTab is the dedicated System proxy surface ([7]). It moderates
// the Windows proxy layers that sit OUTSIDE sing-box's TUN — WinHTTP / WinINET
// / env — which apps read to decide whether to bypass the tunnel. The tab
// composes: the four-layer state panel (with bypass detection), the local
// Pilot endpoints a user can point the system proxy at, and the manual control
// actions. Reads ride the existing transparency snapshot (m.sysProxy, 10s).
func (m model) renderSysProxyTab(width int) string {
	parts := m.secondaryTabPrelude(width)
	parts = append(parts, m.renderSysProxyPilotEndpoints(width)) // Table 1: Pilot proxy ports (what we own + state)
	parts = append(parts, m.renderSysProxyPanel(width))          // Table 2: OS system proxy (state + Pilot relation)
	parts = append(parts, m.renderAppEnvPanel(width))            // Table 3: per-process app env (proxy vars in live PEBs)
	// Pair the narrow control + inbound blocks (~63 / ~80 cols) side-by-side.
	if width >= 116 {
		leftW := (width * 45) / 100
		parts = append(parts, renderTwoColumns(width, leftW,
			m.renderSysProxyActions(leftW),
			m.renderSysProxyInboundPanel(width-leftW-2),
		))
	} else {
		parts = append(parts, m.renderSysProxyActions(width), m.renderSysProxyInboundPanel(width))
	}
	parts = append(parts, m.renderSysProxyHandshakeErrors(width))
	return m.renderTabWithLogs(width, parts)
}

// handshakeErrorsLimit caps rendered per-peer rows in the handshake-errors panel.
const handshakeErrorsLimit = 8

// Handshake-errors table column widths (fixed from value domain).
const (
	hsPeerW  = 16 // peer host (IP only)
	hsProcW  = 22 // process name or "pid N"
	hsSpokeW = 24 // "SOCKS5 client greeting"
)

// renderSysProxyHandshakeErrors shows recent inbound protocol-handshake
// mismatches on pilot's own inbound ports -- a client that spoke the wrong
// protocol (e.g. a SOCKS5 client hitting the HTTP http-bridge :18080). The data
// is the per-peer tally aggregated in the sing-box log-filter pipeline and
// pushed via ProxyHandshakeChecked, so it counts EVERY occurrence (before the
// log-line suppression), answering who knocked, how many times, and over what
// window.
func (m model) renderSysProxyHandshakeErrors(width int) string {
	const title = " Proxy handshake errors (wrong protocol -> pilot inbound) "
	stats := m.handshakeMismatches
	if len(stats) == 0 {
		body := stStyleOK.Render("No protocol-mismatch handshakes on pilot inbound ports.")
		return boxed(title, body, borderDim, width)
	}
	sorted := append([]events.ProxyHandshakeStat(nil), stats...)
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
		padRight("PEER", hsPeerW) + padRight("PROCESS", hsProcW) + padRight("SPOKE", hsSpokeW) +
			padRight("HITS", 6) + padRight("LAST", 10) + "OVER")}
	shown := sorted
	extra := 0
	if len(shown) > handshakeErrorsLimit {
		extra = len(shown) - handshakeErrorsLimit
		shown = shown[:handshakeErrorsLimit]
	}
	resolved := 0
	for _, s := range shown {
		proc := s.Process
		switch {
		case proc != "":
			resolved++
		case s.PID > 0:
			proc = "pid " + strconv.Itoa(s.PID)
			resolved++
		default:
			proc = "—"
		}
		lines = append(lines,
			padRight(truncateTail(s.Peer, hsPeerW-1), hsPeerW)+
				padRight(truncateTail(proc, hsProcW-1), hsProcW)+
				padRight(truncateTail(s.Label, hsSpokeW-1), hsSpokeW)+
				padRight(strconv.Itoa(s.Count), 6)+
				padRight(s.Last.Format("15:04:05"), 10)+
				handshakeSpan(s.First, s.Last))
	}
	if extra > 0 {
		lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more peer(s)", extra)))
	}
	lines = append(lines, "", dimStyle.Render(fmt.Sprintf(
		"%d mismatch handshake(s) from %d peer(s) in the last 10m (resets on sing-box restart).", total, len(stats))))
	if resolved < len(shown) {
		lines = append(lines, dimStyle.Render("PROCESS is best-effort: '—' = the short-lived socket closed before attribution; a retrying client resolves on a later knock."))
	}
	return boxed(title, strings.Join(lines, "\n"), borderWarn, width)
}

// handshakeSpan renders the First..Last window as a compact duration, or "once"
// for a single hit.
func handshakeSpan(first, last time.Time) string {
	d := last.Sub(first)
	if d <= 0 {
		return "once"
	}
	return d.Round(time.Second).String()
}

// inboundPanelLimit caps rendered inbound rows so the panel keeps a compact,
// stable footprint under the layers/endpoints/actions blocks above it.
const inboundPanelLimit = 12

// renderSysProxyInboundPanel shows off-box peers currently connected to a LOCAL
// listening port (sourced from the OS TCP table via discover.InboundConnections,
// NOT clash_api -- clash only sees sing-box-routed egress). This is the surface
// that answers "someone knocked on a port", including servers like RustDesk's
// Direct-IP listener that never appear in Live connections. Observe-only:
// inbound terminating at a local listener is not re-routable by the TUN; it is
// allowed/blocked at the Windows firewall (a later phase).
func (m model) renderSysProxyInboundPanel(width int) string {
	const title = " Inbound connections (off-box -> local listener) "
	if m.transparencyAt.IsZero() && !m.transparencyBusy {
		return boxed(title, dimStyle.Render("Reading OS TCP table..."), borderDim, width)
	}
	conns := m.inbound
	lines := []string{headerStyle.Render(padRight("PEER", 26) + padRight("LOCAL", 9) + padRight("PROCESS", 22) + "PROTO")}
	if len(conns) == 0 {
		lines = append(lines,
			stStyleOK.Render("No external peers connected to local listeners."),
			dimStyle.Render("(loopback / intra-host hidden; TCP only -- iphlpapi has no per-peer inbound UDP)"),
		)
		return boxed(title, strings.Join(lines, "\n"), borderDim, width)
	}
	shown := conns
	extra := 0
	if len(shown) > inboundPanelLimit {
		extra = len(shown) - inboundPanelLimit
		shown = shown[:inboundPanelLimit]
	}
	for _, c := range shown {
		peer := c.RemoteAddr + ":" + strconv.Itoa(c.RemotePort)
		local := ":" + strconv.Itoa(c.LocalPort)
		lines = append(lines,
			padRight(truncateTail(peer, 25), 26)+
				padRight(truncateTail(local, 8), 9)+
				padRight(truncateTail(valueOrDash(c.ProcessName), 21), 22)+
				"tcp")
	}
	if extra > 0 {
		lines = append(lines, dimStyle.Render(fmt.Sprintf("+ %d more inbound connection(s)", extra)))
	}
	lines = append(lines, "", dimStyle.Render(truncateTail("Observe-only: pilot routes OUTBOUND; inbound to a local listener is allowed/blocked at the Windows firewall, not re-routed.", maxInt(16, width-4))))
	return boxed(title, strings.Join(lines, "\n"), borderDim, width)
}

// pilotProxyEndpoint is one local proxy listener a user could point the system
// proxy at: either a sing-box http/mixed/socks inbound (from
// singbox.overrides.extra_inbounds) or a type=proxy client's SOCKS port.
// SystemProxyOK marks the http/mixed ones — WinINET expects an HTTP proxy, so a
// SOCKS listener (e.g. Karing :3067) is a poor system-proxy target (it speaks
// SOCKS, and setting it as a WinINET "proxy" breaks non-CONNECT requests).
type pilotProxyEndpoint struct {
	Tag           string
	Proto         string
	Address       string
	Port          int
	SystemProxyOK bool
}

// pilotInboundEndpoints extracts http/mixed/socks inbounds from
// singbox.overrides.extra_inbounds (the escape-hatch where the http-bridge
// :18080 lives). Slice order is preserved so the panel stays deterministic.
func pilotInboundEndpoints(cfg *config.Config) []pilotProxyEndpoint {
	if cfg == nil {
		return nil
	}
	var out []pilotProxyEndpoint
	for _, raw := range cfg.SingBox.Overrides.ExtraInbounds {
		proto := strings.ToLower(rawMapString(raw, "type"))
		if proto != "http" && proto != "mixed" && proto != "socks" {
			continue
		}
		port := rawMapInt(raw, "listen_port")
		if port <= 0 {
			continue
		}
		host := rawMapString(raw, "listen")
		if host == "" {
			host = "127.0.0.1"
		}
		out = append(out, pilotProxyEndpoint{
			Tag:           rawMapString(raw, "tag"),
			Proto:         proto,
			Address:       host + ":" + strconv.Itoa(port),
			Port:          port,
			SystemProxyOK: proto == "http" || proto == "mixed",
		})
	}
	return out
}

// pilotProxyClientEndpoints lists type=proxy clients in the active profile as
// SOCKS endpoints (SystemProxyOK=false — they speak SOCKS, not HTTP). Iterated
// in profile-member order so rendering is deterministic.
func (m model) pilotProxyClientEndpoints() []pilotProxyEndpoint {
	if m.cfg == nil {
		return nil
	}
	profile := m.activeProfile
	if profile == "" {
		profile = m.cfg.DefaultProfile
	}
	members, ok := m.cfg.Profiles[profile]
	if !ok {
		return nil
	}
	var out []pilotProxyEndpoint
	for _, name := range members {
		spec, ok := m.cfg.Clients[name]
		if !ok || spec.Type != config.TypeProxy || spec.Port <= 0 {
			continue
		}
		out = append(out, pilotProxyEndpoint{
			Tag:           name,
			Proto:         "socks",
			Address:       "127.0.0.1:" + strconv.Itoa(spec.Port),
			Port:          spec.Port,
			SystemProxyOK: false,
		})
	}
	return out
}

// pilotHTTPProxyTarget returns the first http/mixed sing-box inbound address —
// the correct target for a WinINET system proxy — and whether one exists.
func pilotHTTPProxyTarget(cfg *config.Config) (string, bool) {
	for _, ep := range pilotInboundEndpoints(cfg) {
		if ep.SystemProxyOK {
			return ep.Address, true
		}
	}
	return "", false
}

// pilotLocalProxyPorts is the union of (a) type=proxy client SOCKS ports and
// (b) sing-box http/mixed/socks extra_inbounds ports for the active profile.
// detectSysProxyBypass uses this so a system proxy pointed at a Pilot inbound
// (e.g. 127.0.0.1:18080) reads as "intentional — this IS sing-box", not a leak.
func pilotLocalProxyPorts(cfg *config.Config, profile string) map[int]bool {
	ports := localProxyPortsForProfile(cfg, profile)
	if ports == nil {
		ports = map[int]bool{}
	}
	for _, ep := range pilotInboundEndpoints(cfg) {
		ports[ep.Port] = true
	}
	return ports
}

// Table 1 column widths (fixed from each column's value domain).
const (
	spPortW  = 8  // ":65535"
	spProtoW = 7  // "socks" / "mixed"
	spRoleW  = 24 // tag + kind, capped
	spStateW = 11 // "listening" / "not up"
)

// renderSysProxyPilotEndpoints is Table 1 — "Pilot proxy ports": the local
// ports Pilot owns (sing-box http/mixed/socks inbounds + type=proxy client SOCKS
// ports) with their LIVE state (is the port actually listening) and whether
// each is a usable system-proxy target. Answers "which ports does Pilot run and
// what is their state". Cross-links Table 2's "✓ → Pilot (<name>)" by port.
func (m model) renderSysProxyPilotEndpoints(width int) string {
	type spRow struct {
		ep   pilotProxyEndpoint
		role string
	}
	var rows []spRow
	for _, ep := range pilotInboundEndpoints(m.cfg) {
		tag := ep.Tag
		if tag == "" {
			tag = ep.Proto + "-in"
		}
		rows = append(rows, spRow{ep, "sing-box " + tag})
	}
	for _, ep := range m.pilotProxyClientEndpoints() {
		rows = append(rows, spRow{ep, valueOrDash(ep.Tag) + " (proxy client)"})
	}

	lines := []string{headerStyle.Render(
		padRight("PORT", spPortW) + padRight("PROTO", spProtoW) +
			padRight("ROLE", spRoleW) + padRight("STATE", spStateW) + "AS SYSTEM PROXY")}
	if len(rows) == 0 {
		lines = append(lines, dimStyle.Render("No local http/mixed/socks sing-box inbound or proxy client in this profile."))
	}
	for _, r := range rows {
		state := lvlWarnStyle.Render("not up")
		if _, up := portListening(m.controlPorts, r.ep.Port); up {
			state = stStyleOK.Render("listening")
		}
		fit := stStyleOK.Render("✓ WinINET target")
		if !r.ep.SystemProxyOK {
			fit = dimStyle.Render("⚠ SOCKS — app must speak it")
		}
		lines = append(lines,
			padRight(displayProxyTarget(r.ep.Address), spPortW)+
				padRight(r.ep.Proto, spProtoW)+
				padRight(truncateTail(r.role, spRoleW-1), spRoleW)+
				padRight(state, spStateW)+
				fit)
	}
	lines = append(lines, "", dimStyle.Render(truncateTail(
		"Ports Pilot owns. Point a system-proxy layer (table below) at an http/mixed one — sing-box then routes per policy.", maxInt(16, width-4))))
	return boxed(" Pilot proxy ports ", strings.Join(lines, "\n"), borderDim, width)
}

// pilotPortName returns the Pilot endpoint/client tag listening on port, used by
// Table 2's "✓ → Pilot (<name>)" relation. Empty when no Pilot port matches.
func (m model) pilotPortName(port int) string {
	for _, ep := range pilotInboundEndpoints(m.cfg) {
		if ep.Port == port {
			if ep.Tag != "" {
				return ep.Tag
			}
			return ep.Proto + "-in"
		}
	}
	for _, ep := range m.pilotProxyClientEndpoints() {
		if ep.Port == port {
			return ep.Tag
		}
	}
	return ""
}

func (m model) renderSysProxyActions(width int) string {
	target, hasHTTP := pilotHTTPProxyTarget(m.cfg)
	lines := []string{headerStyle.Render("WinINET / current user")}
	if hasHTTP {
		lines = append(lines, wrapPanelText("[s] use Pilot HTTP proxy: "+target, width))
	} else {
		lines = append(lines, dimStyle.Render(wrapPanelText("[s] unavailable: no HTTP/mixed inbound configured", width)))
	}
	lines = append(lines,
		"[x] turn off WinINET proxy",
		"",
		dimStyle.Render(wrapPanelText("WinHTTP and environment: read-only.", width)),
	)
	return boxed(" System proxy control ", strings.Join(lines, "\n"), borderDim, width)
}

// --- raw map helpers for []map[string]any extra_inbounds -------------------

func rawMapString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	s, _ := m[key].(string)
	return strings.TrimSpace(s)
}

func rawMapInt(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	switch n := m[key].(type) {
	case int:
		return n
	case int64:
		return int(n)
	case uint64:
		return int(n)
	case float64:
		return int(n)
	case string:
		if v, err := strconv.Atoi(strings.TrimSpace(n)); err == nil {
			return v
		}
	}
	return 0
}

// --- control actions (manual, user-layer HKCU mutations) -------------------

// sysProxyActionMsg reports the result of a WinINET HKCU mutation back to the
// model so it can log the outcome and trigger an immediate snapshot refresh.
type sysProxyActionMsg struct {
	action string // "set" | "disable"
	target string // server, for "set"
	err    error
	at     time.Time
}

func setSysProxyPilotCmd(server string) tea.Cmd {
	return func() tea.Msg {
		err := discover.SetWinINETUserProxy(server)
		return sysProxyActionMsg{action: "set", target: server, err: err, at: time.Now()}
	}
}

func disableSysProxyUserCmd() tea.Cmd {
	return func() tea.Msg {
		err := discover.DisableWinINETUserProxy()
		return sysProxyActionMsg{action: "disable", err: err, at: time.Now()}
	}
}

// applySysProxyActionMsg logs the mutation result and, on success, forces an
// immediate transparency re-read so the panel reflects the new state without
// waiting for the 10s tick.
func (m model) applySysProxyActionMsg(msg sysProxyActionMsg) (model, tea.Cmd) {
	if msg.err != nil {
		m.appendLog(events.LogEntry{
			At:     msg.at,
			Level:  events.LvlWarn,
			Source: events.SrcUI,
			Msg:    "system proxy " + msg.action + " failed: " + msg.err.Error(),
		})
		return m, nil
	}
	var done string
	switch msg.action {
	case "set":
		done = "WinINET (HKCU) proxy set to " + msg.target
	case "disable":
		done = "WinINET (HKCU) proxy turned off"
	default:
		done = "system proxy " + msg.action + " applied"
	}
	m.appendLog(events.LogEntry{At: msg.at, Level: events.LvlInfo, Source: events.SrcUI, Msg: done})
	m.transparencyBusy = true
	return m, refreshTransparencySnapshotCmd()
}

// handleSysProxyActionKey runs the [s]/[x] System proxy actions. Returns
// handled=false when the key is not a System-proxy action (or the tab/popup
// guard fails) so the caller falls through to the normal key pipeline.
func (m model) handleSysProxyActionKey(msg tea.KeyMsg) (model, tea.Cmd, bool) {
	if m.popup != nil || m.activeTab != tabSysProxy {
		return m, nil, false
	}
	switch shortcut(msg) {
	case "s":
		target, ok := pilotHTTPProxyTarget(m.cfg)
		if !ok {
			m.appendLog(events.LogEntry{At: time.Now(), Level: events.LvlWarn, Source: events.SrcUI,
				Msg: "system proxy: no http/mixed sing-box inbound to point WinINET at"})
			return m, nil, true
		}
		m.appendLog(events.LogEntry{At: time.Now(), Level: events.LvlInfo, Source: events.SrcUI,
			Msg: fmt.Sprintf("system proxy action: point WinINET (HKCU) at %s", target)})
		return m, setSysProxyPilotCmd(target), true
	case "x":
		m.appendLog(events.LogEntry{At: time.Now(), Level: events.LvlInfo, Source: events.SrcUI,
			Msg: "system proxy action: turn off WinINET (HKCU) proxy"})
		return m, disableSysProxyUserCmd(), true
	}
	return m, nil, false
}
