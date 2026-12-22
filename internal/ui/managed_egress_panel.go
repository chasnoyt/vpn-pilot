package ui

import (
	"strings"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/sbgen"
)

// consumerRide is a managed-egress consumer's tunnel status.
type consumerRide int

const (
	rideOK     consumerRide = iota // reaches the internet through pilot routing
	rideWarn                       // configured but its listener is down
	rideBypass                     // present but NOT routed through pilot (leak/opt-in)
)

// managedConsumer is one row of the Managed egress panel — an egress consumer
// pilot knows about and whether it rides the tunnel.
type managedConsumer struct {
	name   string
	detail string
	ride   consumerRide
	note   string
}

// managedEgressConsumers derives the consumer rows from config + live listening
// ports + doctor findings. Pure over its inputs so it is unit-tested without a
// model: the egress bridge (rides when enabled and its listener is up), the
// three configured bypass channels (tun_route_exclude_address,
// admin_bypass_hosts, auto process_name -> direct — the traffic that legally
// skips pilot routing by design, previously invisible outside effective.json),
// and WSL2 (shown as a bypass when the wsl.egress finding is present).
func managedEgressConsumers(cfg *config.Config, profile string, ports []discover.Port, findings []events.ConfigFinding) []managedConsumer {
	var out []managedConsumer

	if cfg != nil && cfg.EgressBridge.IsEnabled() {
		listen := strings.TrimSpace(cfg.EgressBridge.Listen)
		c := managedConsumer{
			name:   "egress bridge",
			detail: listen + " -> sing-box " + strings.TrimSpace(cfg.EgressBridge.Upstream),
			ride:   rideWarn,
			note:   "listener down",
		}
		if _, port, ok := splitProxyServer(listen); ok {
			if _, up := portListening(ports, port); up {
				c.ride, c.note = rideOK, "rides tunnel"
			}
		}
		out = append(out, c)
	}

	// Configured bypass surface — auto mode only: in manual mode the
	// generator never runs, so these YAML knobs produce no bypass.
	if cfg != nil && cfg.SingBox.ConfigMode != config.SingBoxConfigModeManual {
		if excl := cfg.SingBox.TUNRouteExcludeAddress; len(excl) > 0 {
			out = append(out, managedConsumer{
				name:   "route excludes",
				detail: strings.Join(excl, ", "),
				ride:   rideBypass,
				note:   "skips TUN (opt-in) - tun_route_exclude_address",
			})
		}
		if cidrs := cfg.SingBox.AdminBypassCIDRs(); len(cidrs) > 0 {
			out = append(out, managedConsumer{
				name:   "admin bypass",
				detail: strings.Join(cidrs, ", "),
				ride:   rideBypass,
				note:   "skips TUN (opt-in) - admin_bypass_hosts",
			})
		}
		if procs := sbgen.AutoBypassProcessNames(cfg, profile); len(procs) > 0 {
			out = append(out, managedConsumer{
				name:   "client bypass",
				detail: strings.Join(procs, ", "),
				ride:   rideBypass,
				note:   "routed direct - auto_process_bypass",
			})
		}
	}

	for _, f := range findings {
		if f.Field == "wsl.egress" {
			out = append(out, managedConsumer{
				name:   "WSL2",
				detail: "vEthernet (WSL)",
				ride:   rideBypass,
				note:   "not integrated - bypasses VPN (USERGUIDE#wsl-egress)",
			})
			break
		}
	}
	return out
}

// renderManagedEgress renders the Managed egress panel — the full egress
// surface: who rides pilot routing (bridge) and who bypasses it, both
// unintended (WSL2) and configured (route excludes / admin bypass / auto
// process bypass). Returns "" when there is nothing to show (no bridge, no
// bypasses, no WSL) so the Connections tab stays compact on a plain host.
func (m model) renderManagedEgress(width int) string {
	consumers := managedEgressConsumers(m.cfg, m.activeProfile, m.controlPorts, m.configFindings)
	if len(consumers) == 0 {
		return ""
	}
	const title = " Managed egress (rides pilot routing vs bypasses) "
	lines := []string{headerStyle.Render(padRight("CONSUMER", 15) + padRight("VIA", 40) + "STATUS")}
	border := borderDim
	for _, c := range consumers {
		var status string
		switch c.ride {
		case rideOK:
			status = stStyleOK.Render("rides ✓  " + c.note)
		case rideWarn:
			status = lvlWarnStyle.Render("⚠ " + c.note)
			border = borderWarn
		default:
			status = dimStyle.Render("↯ " + c.note)
		}
		lines = append(lines,
			padRight(truncateTail(c.name, 14), 15)+
				padRight(truncateTail(c.detail, 39), 40)+
				status)
	}
	return boxed(title, strings.Join(lines, "\n"), border, width)
}
