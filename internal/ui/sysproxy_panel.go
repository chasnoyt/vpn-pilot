package ui

import (
	"strconv"
	"strings"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

// Table 2 column widths and typical consumers of each proxy layer.
const (
	osAffectsW  = 18 // "CLI · curl·py·go"
	osStateW    = 8  // "direct"
	osTargetW   = 23 // host:port, capped (loopback shown as :port)
	osRelationW = 24 // "✓ → Pilot (<name>)"

	osCompactRelationW = 22 // fits "✗ bypass — not Pilot" and a separator
	osMinTargetW       = 11 // fits a loopback port and leaves room for a separator
	osEnvLayer         = "ENV HTTP(S)_PROXY"
	osLayerW           = len(osEnvLayer) // longest VIA label

	affectsWinHTTP = "services · BITS"
	affectsWinINET = "browsers · .NET"
	affectsHKLM    = "machine browsers"
	affectsENV     = "CLI · curl·py·go"
)

// renderSysProxyPanel is Table 2 — "OS system proxy": the Windows proxy layers
// the OS exposes (WinHTTP / WinINET user+machine / env), each row showing who
// it AFFECTS, its STATE, the TARGET it points at (loopback shown as :port), and
// Pilot's RELATION to that target (points at a Pilot port = ✓, else ✗ bypass).
// Render-only; source rides the transparency snapshot.
func (m model) renderSysProxyPanel(width int) string {
	title := " OS system proxy "
	if m.transparencyAt.IsZero() && !m.transparencyBusy {
		return boxed(title, dimStyle.Render("Reading WinHTTP / WinINET / env proxy settings..."), borderDim, width)
	}
	if !m.transparencyAt.IsZero() {
		title = " OS system proxy · " + m.transparencyAt.Format("15:04:05") + " "
	}
	ports := pilotLocalProxyPorts(m.cfg, m.activeProfile)
	innerW := maxInt(1, width-4)

	columns := osProxyColumns{target: osTargetW, relation: osRelationW}
	if innerW < osAffectsW+osStateW+osTargetW+osRelationW+osLayerW {
		columns = osProxyColumns{
			target:   innerW - osAffectsW - osStateW - osCompactRelationW - osLayerW,
			relation: osCompactRelationW,
		}
	}
	var lines []string
	if columns.stacked() {
		lines = append(lines, headerStyle.Render("VIA  STATE · TARGET"), dimStyle.Render("     AFFECTS · PILOT RELATION"))
	} else {
		lines = append(lines, headerStyle.Render(columns.row("AFFECTS", "STATE", "TARGET", "PILOT RELATION", "VIA")))
	}

	wh := m.sysProxy.WinHTTP
	whState, whTarget, whActive := "direct", "", false
	if !wh.Direct && wh.Server != "" {
		whState, whTarget, whActive = "on", wh.Server, true
	}
	lines = append(lines, m.osProxyRow(columns, affectsWinHTTP, whState, whTarget, whActive, ports, "WinHTTP"))

	wu := m.sysProxy.WinINETUser
	lines = append(lines, m.osProxyRow(columns, affectsWinINET, wininetState(wu), wu.Server, wu.Enable && wu.Server != "", ports, "WinINET (user)"))

	if hk := m.sysProxy.WinINETMachine; hk.Enable || hk.Server != "" || hk.AutoConfigURL != "" {
		lines = append(lines, m.osProxyRow(columns, affectsHKLM, wininetState(hk), hk.Server, hk.Enable && hk.Server != "", ports, "WinINET (HKLM)"))
	}

	envTarget := m.sysProxy.EnvProxy.HTTPSProxy
	if envTarget == "" {
		envTarget = m.sysProxy.EnvProxy.HTTPProxy
	}
	envState := "—"
	if envTarget != "" {
		envState = "set"
	}
	lines = append(lines, m.osProxyRow(columns, affectsENV, envState, envTarget, envTarget != "", ports, osEnvLayer))

	// Detail lines (the long values that don't fit a column).
	var details []string
	if pac := m.sysProxy.WinINETUser.AutoConfigURL; pac != "" {
		details = append(details, lvlWarnStyle.Render(truncateTail("wininet PAC   "+pac+"  (apps follow PAC, not sing-box)", innerW)))
	}
	if ov := m.sysProxy.WinINETUser.Override; ov != "" {
		details = append(details, dimStyle.Render(truncateTail("wininet bypass  "+compactList(ov, ";", 6), innerW)))
	}
	if np := m.sysProxy.EnvProxy.NoProxy; np != "" {
		details = append(details, dimStyle.Render(truncateTail("no_proxy        "+np, innerW)))
	}

	border := borderDim
	if bypass := detectSysProxyBypass(m.cfg, m.activeProfile, m.sysProxy); len(bypass) > 0 {
		border = borderWarn
		details = append(details, lvlWarnStyle.Render(truncateTail("✗ fix: "+bypass[0].action, innerW)))
	}
	for _, e := range m.sysProxy.Errors {
		details = append(details, dimStyle.Render(truncateTail("err  "+e, innerW)))
	}
	if len(details) > 0 {
		lines = append(lines, "")
		lines = append(lines, details...)
	}
	return boxed(title, strings.Join(lines, "\n"), border, width)
}

// osProxyRow renders one OS-proxy layer row. relation is the core of Table 2:
// an active layer whose loopback target matches a Pilot port reads as "✓ → Pilot
// (<name>)"; any other target is "✗ bypass — not Pilot"; an inactive layer is
// "— no proxy".
func (m model) osProxyRow(columns osProxyColumns, affects, state, target string, active bool, ports map[int]bool, via string) string {
	disp := "—"
	relation := dimStyle.Render("— no proxy")
	if active {
		if disp = displayProxyTarget(target); disp == "" {
			disp = "—"
		}
		if host, port, ok := splitProxyServer(target); ok && isLocalHost(host) && ports[port] {
			relation = stStyleOK.Render("✓ → Pilot (" + valueOrDash(m.pilotPortName(port)) + ")")
		} else {
			relation = lvlWarnStyle.Render("✗ bypass — not Pilot")
		}
	}
	return columns.row(affects, state, disp, relation, via)
}

type osProxyColumns struct {
	target, relation int
}

func (c osProxyColumns) stacked() bool {
	return c.target < osMinTargetW
}

func (c osProxyColumns) row(affects, state, target, relation, via string) string {
	if c.stacked() {
		return via + "  " + state + " · " + truncateTail(target, osTargetW-1) + "\n" +
			"  " + affects + " · " + relation
	}
	return padRight(affects, osAffectsW) + padRight(state, osStateW) +
		padRight(truncateTail(target, c.target-1), c.target) +
		padRight(truncateTail(relation, c.relation-1), c.relation) + via
}

func wininetState(p discover.WinINETProxy) string {
	if p.Enable {
		return "on"
	}
	return "off"
}

// displayProxyTarget strips a loopback host (127.0.0.1 / localhost / ::1) to a
// bare ":port"; a non-loopback host stays "host:port" (that IS the leak we want
// fully visible). Unparseable input is returned trimmed.
func displayProxyTarget(server string) string {
	host, port, ok := splitProxyServer(server)
	if !ok {
		return strings.TrimSpace(server)
	}
	if isLocalHost(host) {
		return ":" + strconv.Itoa(port)
	}
	return host + ":" + strconv.Itoa(port)
}

// compactList keeps the first `keep` sep-separated tokens and appends "… +N"
// for the remainder, so a long bypass/override list stays one line.
func compactList(s, sep string, keep int) string {
	parts := strings.Split(s, sep)
	if len(parts) <= keep {
		return s
	}
	return strings.Join(parts[:keep], sep) + sep + "… +" + strconv.Itoa(len(parts)-keep)
}

// sysProxyBypass is one detected leak path: an enabled system-proxy layer
// whose server does not point at any sing-box local SOCKS port from the
// active profile, meaning any app reading that layer will skip TUN.
type sysProxyBypass struct {
	source  string // "WinINET" / "WinHTTP" / "ENV"
	server  string
	message string
	action  string
}

// detectSysProxyBypass scans WinHTTP, WinINET HKCU/HKLM, and env vars for
// proxy targets that do not match the active profile's local SOCKS ports.
// A match means the layer is intentionally pointing at sing-box's own
// upstream — that is the user's choice, not a leak. A mismatch is what we
// flag.
func detectSysProxyBypass(cfg *config.Config, profile string, info discover.SystemProxyInfo) []sysProxyBypass {
	// Union of proxy-client SOCKS ports AND sing-box http/mixed/socks
	// extra_inbounds (e.g. the http-bridge :18080) — a system proxy pointed at
	// any of these IS sing-box, not a leak.
	ports := pilotLocalProxyPorts(cfg, profile)
	var out []sysProxyBypass

	if !info.WinHTTP.Direct && info.WinHTTP.Server != "" {
		if !proxyServerMatchesLocal(info.WinHTTP.Server, ports) {
			out = append(out, sysProxyBypass{
				source:  "WinHTTP",
				server:  info.WinHTTP.Server,
				message: "WinHTTP machine proxy points at " + info.WinHTTP.Server + " — Windows services bypass sing-box",
				action:  "review machine-wide proxy: `netsh winhttp show proxy` and unset with `netsh winhttp reset proxy` if unintended",
			})
		}
	}

	if info.WinINETUser.Enable && info.WinINETUser.Server != "" {
		if !proxyServerMatchesLocal(info.WinINETUser.Server, ports) {
			out = append(out, sysProxyBypass{
				source:  "WinINET",
				server:  info.WinINETUser.Server,
				message: "WinINET user proxy " + info.WinINETUser.Server + " bypasses sing-box for Edge/Chrome/IE/.NET apps",
				action:  "Settings → Network & internet → Proxy → turn off Use a proxy server (or point it at a sing-box mixed inbound)",
			})
		}
	}

	if info.WinINETUser.AutoConfigURL != "" {
		out = append(out, sysProxyBypass{
			source:  "WinINET PAC",
			server:  info.WinINETUser.AutoConfigURL,
			message: "WinINET PAC URL active: " + info.WinINETUser.AutoConfigURL + " — apps follow PAC rules, not sing-box routing",
			action:  "review PAC contents; if unintended, clear AutoConfigURL in Internet Options",
		})
	}

	envProxy := info.EnvProxy.HTTPSProxy
	if envProxy == "" {
		envProxy = info.EnvProxy.HTTPProxy
	}
	if envProxy != "" && !proxyServerMatchesLocal(envProxy, ports) {
		out = append(out, sysProxyBypass{
			source:  "ENV",
			server:  envProxy,
			message: "HTTP(S)_PROXY env var = " + envProxy + " — CLI tools (curl, python, go, npm) bypass sing-box",
			action:  "unset HTTP_PROXY/HTTPS_PROXY in your shell or System Properties → Environment Variables",
		})
	}

	return out
}

// localProxyPortsForProfile returns the set of local SOCKS ports declared
// by type=proxy clients in the active profile. Used to decide whether an
// enabled WinHTTP/WinINET/env proxy points at sing-box itself (intentional)
// vs an unrelated third-party proxy (a leak).
func localProxyPortsForProfile(cfg *config.Config, profile string) map[int]bool {
	ports := map[int]bool{}
	if cfg == nil {
		return ports
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	members, ok := cfg.Profiles[profile]
	if !ok {
		return ports
	}
	for _, name := range members {
		spec, ok := cfg.Clients[name]
		if !ok {
			continue
		}
		if spec.Type == config.TypeProxy && spec.Port > 0 {
			ports[spec.Port] = true
		}
	}
	return ports
}

// proxyServerMatchesLocal returns true when server is a "127.0.0.1:<port>"
// (or "localhost:<port>") form whose port matches one of the local SOCKS
// ports for the active profile. URL forms are stripped to host:port first.
func proxyServerMatchesLocal(server string, ports map[int]bool) bool {
	host, port, ok := splitProxyServer(server)
	if !ok {
		return false
	}
	if !isLocalHost(host) {
		return false
	}
	return ports[port]
}

// splitProxyServer tolerates the assorted forms WinHTTP/WinINET/env proxy
// fields can take: "host:port", "scheme://host:port", and bypass-prefixed
// forms like "http=host:port;https=host:port" (WinINET per-protocol).
func splitProxyServer(server string) (host string, port int, ok bool) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", 0, false
	}
	if strings.Contains(server, ";") || strings.Contains(server, "=") {
		for _, part := range strings.Split(server, ";") {
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				part = part[eq+1:]
			}
			h, p, ok := splitProxyServer(part)
			if ok {
				return h, p, true
			}
		}
		return "", 0, false
	}
	if idx := strings.Index(server, "://"); idx >= 0 {
		server = server[idx+3:]
		if slash := strings.IndexByte(server, '/'); slash >= 0 {
			server = server[:slash]
		}
	}
	colon := strings.LastIndexByte(server, ':')
	if colon < 0 {
		return "", 0, false
	}
	host = server[:colon]
	portStr := server[colon+1:]
	p, err := strconv.Atoi(portStr)
	if err != nil || p <= 0 {
		return "", 0, false
	}
	return host, p, true
}

func isLocalHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "127.0.0.1", "::1", "localhost":
		return true
	}
	return false
}
