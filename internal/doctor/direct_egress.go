package doctor

import (
	"context"
	"fmt"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/egress"
)

// liveDirectProbe runs one direct (unmanaged-path) canary probe. LiveSystem
// wires this; tests stub System.DirectProbe with a canned result.
func liveDirectProbe(ctx context.Context, host string, timeout time.Duration) egress.DirectResult {
	return egress.NewDirectProber(host, timeout).Probe(ctx)
}

// checkDirectEgress probes the path a proxy-ignorant app takes when
// egress.direct.enabled and renders a verdict about exactly that — "what
// happens to an app that ignores the proxy settings" (B123).
//
// The probe is a plain dial ON PURPOSE (see internal/egress/direct.go): when
// the pilot's own TUN holds the default route, the dial is captured by the TUN
// like any other unproxied app. That makes the verdict useless as evidence
// about the physical link/ISP while the TUN is up — a dead pilot TCP plane
// (B133) kills this canary just as thoroughly as a dead ISP does. The
// attribution therefore branches on whether the pilot TUN is up:
//
//   - alive → INFO. Unproxied apps have internet. No claim about which path
//     carried the packets.
//   - dead + pilot TUN up → WARN pointing INTO the pilot (tun.tcp finding),
//     explicitly not at the ISP.
//   - dead + pilot TUN down + tunnel-type client in profile → WARN "the tunnel
//     rides on this same path"; check the physical link/ISP.
//   - dead + pilot TUN down + proxy-only profile → WARN with the sharper
//     consequence: apps that ignore the proxy settings will hang.
//
// Observation-only, like the rest of egress: never LevelError, never aborts
// pre-flight — a flaky ISP must not block starting the very tool that
// diagnoses it.
func checkDirectEgress(cfg *config.Config, sys System, profile string) []Finding {
	if cfg == nil || !cfg.Egress.Direct.Enabled || sys.DirectProbe == nil {
		return nil
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}

	timeout := cfg.Egress.Direct.Timeout
	if timeout <= 0 {
		timeout = egress.DefaultDirectTimeout
	}
	// Two stages (DNS, TCP) + slack.
	ctx, cancel := context.WithTimeout(context.Background(), 2*timeout+time.Second)
	defer cancel()
	res := sys.DirectProbe(ctx, cfg.Egress.Direct.Host, timeout)

	if res.Alive() {
		return []Finding{{
			Level:   LevelInfo,
			Field:   "egress.direct",
			Message: fmt.Sprintf("direct (unproxied) path alive via %s — apps that ignore proxy settings have internet", res.Host),
		}}
	}

	stage := "TCP connect"
	if !res.DNSOK {
		stage = "DNS resolve"
	}
	msg := fmt.Sprintf("direct (unproxied) path DEAD via %s: %s failed (%s)",
		res.Host, stage, res.Cause)
	if res.Err != "" {
		msg += ": " + res.Err
	}

	pilotTUNUp := false
	if sys.Adapters != nil {
		pilotTUNUp = tunAdapterUp(sys.Adapters(), cfg.SingBox.TUNInterface)
	}
	hasTunnel := false
	for _, name := range cfg.Profiles[profile] {
		if spec, ok := cfg.Clients[name]; ok && spec.Type == config.TypeTunnel {
			hasTunnel = true
			break
		}
	}

	var suggestion string
	switch {
	case pilotTUNUp:
		suggestion = "The probe's dial was captured by the pilot TUN (it owns the routes), so this verdict is about the pilot path, not the physical link — " +
			"check the tun.tcp finding and sing-box routing first; to test the raw ISP link, probe with the watchdog stopped."
	case hasTunnel:
		suggestion = "The tunnel-type client rides on this same path and will follow it down. " +
			"Check the physical link/ISP; if the outage is intentional (kill-switch firewall), ignore or disable egress.direct."
	default:
		suggestion = "Apps that ignore the proxy settings use this path and will hang. " +
			"Check the physical link/ISP; if the outage is intentional (kill-switch firewall), ignore or disable egress.direct."
	}

	return []Finding{{
		Level:      LevelWarn,
		Field:      "egress.direct",
		Message:    msg,
		Suggestion: suggestion,
	}}
}
