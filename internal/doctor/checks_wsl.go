package doctor

import (
	"fmt"
	"net"
	"strconv"
	"strings"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/winnet"
	"singbox-watchdog/internal/wslintegration"
)

// checkWSLEgress surfaces that a WSL2 virtual network is active on the host.
// On Windows 10 (no WSL "mirrored" networking mode — that is Windows 11 only),
// WSL2 runs in a separate NAT'd VM whose egress does NOT traverse sing-box's
// TUN, so WSL traffic bypasses the vpn-pilot tunnel entirely (a git clone / apt
// inside WSL will not use the VPN — see docs/dev/PLAN.WSL-EGRESS.md / B114).
//
// Level is INFO, not WARN: whether it matters depends on whether the user needs
// WSL in the tunnel, and the vEthernet (WSL) adapter is present for Docker
// Desktop's WSL2 backend too — so a WARN would false-alarm on the common
// Docker-Desktop machine. It is surfaced as a fact so "WSL has no internet"
// stops being an undiagnosable mystery (this session, 2026-06-30, spent a long
// hunt on exactly it).
//
// When the live WSL network resolves (sys.WSLNet), the finding names the exact
// subnet and the concrete firewall command for THIS machine (built by
// internal/wslintegration from the proven recipe); otherwise it points at the
// generic USERGUIDE recipe. Detection stays native and cheap — the adapter
// match and the WSLNet resolver read the already-native winnet tables, never
// spawning wsl.exe or probing.
func checkWSLEgress(cfg *config.Config, sys System) []Finding {
	if sys.Adapters == nil || !wslNetworkActive(sys.Adapters()) {
		return nil
	}
	f := Finding{
		Level:      LevelInfo,
		Field:      "wsl.egress",
		Message:    "WSL2 network active (vEthernet (WSL)); on Windows 10 WSL traffic bypasses the sing-box VPN tunnel",
		Suggestion: "if WSL needs the VPN, route it through the egress bridge — see USERGUIDE.md#wsl-egress",
	}
	if sys.WSLNet != nil {
		if gw, subnet, prefix, ok := sys.WSLNet(); ok {
			if plan, ok := wslintegration.NewPlan(gw, prefix, bridgePortFromConfig(cfg), "WSL"); ok {
				f.Message = fmt.Sprintf("WSL2 network active (vEthernet (WSL), %s); WSL traffic bypasses the sing-box VPN tunnel", subnet)
				f.Suggestion = fmt.Sprintf("route WSL through the bridge — %s ; then write %s (see USERGUIDE.md#wsl-egress)",
					plan.FirewallAllowCommand(), wslintegration.ProxyScriptPath)
			}
		}
	}
	return []Finding{f}
}

// wslNetworkActive reports whether the host has an up "vEthernet (WSL)" Hyper-V
// adapter — the marker that WSL2 networking is live (used by any WSL2 distro,
// including Docker Desktop's backend). Matched case-insensitively against the
// adapter Name and Description so a localized/renamed alias still hits.
func wslNetworkActive(adapters []discover.Adapter) bool {
	for _, a := range adapters {
		if !a.Up {
			continue
		}
		hay := strings.ToLower(a.Name + " " + a.Description)
		if strings.Contains(hay, "vethernet") && strings.Contains(hay, "wsl") {
			return true
		}
	}
	return false
}

// liveWSLNet is the LiveSystem WSLNet resolver: it reads the native winnet
// adapter + route tables and derives the WSL host gateway + subnet. ok=false on
// any read error or when WSL2 networking is absent.
func liveWSLNet() (gateway, subnet string, prefix int, ok bool) {
	adapters, err1 := winnet.AdaptersAddresses()
	routes, err2 := winnet.IPForwardTable()
	if err1 != nil || err2 != nil {
		return "", "", 0, false
	}
	return wslintegration.DeriveNet(adapters, routes)
}

// bridgePortFromConfig returns the egress-bridge listen port (the port WSL is
// pointed at), parsed from cfg.EgressBridge.Listen, defaulting to 18080.
func bridgePortFromConfig(cfg *config.Config) int {
	const def = 18080
	if cfg == nil {
		return def
	}
	listen := strings.TrimSpace(cfg.EgressBridge.Listen)
	if listen == "" {
		return def
	}
	if _, portStr, err := net.SplitHostPort(listen); err == nil {
		if p, convErr := strconv.Atoi(portStr); convErr == nil && p > 0 {
			return p
		}
	}
	return def
}
