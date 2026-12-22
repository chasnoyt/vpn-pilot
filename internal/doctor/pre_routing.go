package doctor

import (
	"fmt"
	"strings"

	"singbox-watchdog/internal/bootstrapdiag"
	"singbox-watchdog/internal/config"
)

const preRoutingOpenVPNBootstrapField = "routing.preflight.openvpn_bootstrap"
const preRoutingAnyConnectBootstrapField = "routing.preflight.anyconnect_bootstrap"

func checkPreRoutingReadiness(cfg *config.Config, sys System, profile string) []Finding {
	if cfg == nil || sys.VPNProfiles == nil {
		return nil
	}
	var out []Finding
	for _, ep := range bootstrapdiag.Analyze(cfg, profile, sys.VPNProfiles()) {
		if ep.Covered {
			continue
		}
		if cfg.Routing.AutoBootstrap && bootstrapdiag.Covered(cfg, ep.Host) {
			continue
		}
		name := bootstrapTypeLabel(ep.Type)
		level := LevelWarn
		message := fmt.Sprintf(
			"%s endpoint %s should go direct before Routing Setup Master; otherwise bootstrap traffic can be routed through the current VPN owner",
			name, bootstrapdiag.Label(ep))
		suggestion := fmt.Sprintf(
			"before connecting %s, add a direct bootstrap rule for %s: routing.rules: - match: { %s } outbound: direct; then run Routing Setup Master [r]/[m]",
			name, bootstrapdiag.Label(ep), ep.Match)
		if cfg.Routing.AutoBootstrap {
			level = LevelInfo
			message = fmt.Sprintf(
				"%s endpoint %s will be covered by generated auto-bootstrap direct rules",
				name, bootstrapdiag.Label(ep))
			suggestion = "routing.auto_bootstrap is enabled; generated sing-box config will route this bootstrap endpoint direct"
		}
		out = append(out, Finding{
			Level:      level,
			Field:      bootstrapField(ep.Type),
			Client:     ep.Client,
			Message:    message,
			Suggestion: suggestion,
		})
	}
	return out
}

func bootstrapField(typ string) string {
	if strings.EqualFold(strings.TrimSpace(typ), "anyconnect") {
		return preRoutingAnyConnectBootstrapField
	}
	return preRoutingOpenVPNBootstrapField
}

func bootstrapTypeLabel(typ string) string {
	switch strings.ToLower(strings.TrimSpace(typ)) {
	case "anyconnect":
		return "AnyConnect"
	case "openvpn":
		return "OpenVPN"
	default:
		return "VPN"
	}
}
