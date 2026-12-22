package doctor

import (
	"fmt"
	"strings"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/proxyguard"
)

// sysProxyBypassField keys the finding; USERGUIDE.md#proxy-bypass explains it.
const sysProxyBypassField = "proxy.bypass"

// liveWinINETProxy reads the per-user WinINET proxy (Enable / Server /
// Override) through the same discover layer the Diagnose panel uses.
func liveWinINETProxy() (discover.WinINETProxy, bool) {
	return discover.SystemProxy().WinINETUser, true
}

// checkSystemProxyBypass reports tunnel bootstrap endpoints
// (singbox.tun_route_exclude_address) that the WinINET bypass list does not
// cover while a loopback system proxy is on.
//
// Why this matters (2026-09-03): the TUN exclude keeps those destinations off
// sing-box at the routing layer, but a client that honours the system proxy
// never reaches the routing layer — Cisco AnyConnect with ProxySettings=Native
// opens its SSL control channel through 127.0.0.1:3067 when the direct
// attempt fails, the proxy client dials the corporate gateway through its
// exit, and a degraded proxy client turns into "entire VPN connection is
// being re-established" loops (45 that day) with a CPU storm on each. The
// domain bypass alone does not help: AnyConnect connects by IP.
//
// proxyguard appends the same patterns on its own (EntriesForConfig), so in a
// healthy run this stays silent; it fires when the guard is not running, when
// its write failed, or between a proxy client's rewrite of the list and the
// guard's next re-assert. Silent when there is no loopback proxy (nothing to
// bypass), no exclude list, or the facts are not readable.
func checkSystemProxyBypass(cfg *config.Config, sys System) []Finding {
	if cfg == nil || sys.WinINETProxy == nil {
		return nil
	}
	patterns := proxyguard.EndpointBypassPatterns(cfg)
	if len(patterns) == 0 {
		return nil
	}
	p, ok := sys.WinINETProxy()
	if !ok || !p.Enable {
		return nil
	}
	server := strings.TrimSpace(p.Server)
	if server == "" || !proxyguard.IsLoopbackProxy(server) {
		return nil
	}
	var missing []string
	for _, pat := range patterns {
		rep := proxyguard.PatternRepresentative(pat)
		if rep == "" {
			continue
		}
		if !proxyguard.BypassCovers(p.Override, rep) {
			missing = append(missing, pat)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	list := strings.Join(missing, ", ")
	msg := fmt.Sprintf(
		"WinINET system proxy %s is on and %d tunnel bootstrap endpoint(s) from singbox.tun_route_exclude_address are missing from its bypass list: %s — apps that honor the system proxy (Cisco AnyConnect with ProxySettings=Native, browsers) reach them through the local proxy and its exit instead of directly, so a degraded proxy client takes the tunnel's control channel down with it",
		server, len(missing), list)
	suggestion := fmt.Sprintf(
		"proxyguard appends them within 30s while the pilot runs (look for 'proxyguard: appended' in the Operations log); to apply now add %s under Internet Options → Connections → LAN settings → Advanced → Exceptions — see USERGUIDE.md#proxy-bypass",
		strings.Join(missing, ";"))
	return []Finding{{
		Level:      LevelWarn,
		Field:      sysProxyBypassField,
		Message:    msg,
		Suggestion: suggestion,
	}}
}
