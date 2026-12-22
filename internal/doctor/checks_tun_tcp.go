package doctor

import (
	"context"
	"fmt"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/sbgen"
	"singbox-watchdog/internal/tunprobe"
	"singbox-watchdog/internal/winnet"
)

// liveTUNPlaneProbe runs one two-leg probe of the pilot's own TUN. LiveSystem
// wires this; tests stub System.TUNPlane with a canned result.
func liveTUNPlaneProbe(ctx context.Context, peer string, timeout time.Duration) tunprobe.Result {
	return tunprobe.NewProber(peer, timeout).Probe(ctx)
}

// liveNetworkCategory (Network List Manager COM) and liveFirewallProfiles
// (registry) are the facts behind the B133 root-cause attribution — no
// PowerShell, no WMI. Errors collapse to "unknown": the attribution is an
// explanation added to a finding the probe already proved, never a finding of
// its own.
func liveNetworkCategory(alias string) (winnet.NetworkCategory, bool) {
	cat, err := winnet.AdapterNetworkCategory(alias)
	if err != nil {
		return 0, false
	}
	return cat, true
}

func liveFirewallProfiles() map[winnet.NetworkCategory]winnet.FirewallProfile {
	profiles, err := winnet.FirewallProfiles()
	if err != nil && len(profiles) == 0 {
		return nil
	}
	return profiles
}

// TUNPlaneCheck runs only the TUN TCP-plane check. The orchestrator's runtime
// watcher (internal/orchestrator/tunplane.go) calls this on its own cadence:
// the full doctor.Run is a pre-flight sweep too heavy — and too noisy — to
// repeat every few minutes, while this single check is two loopback-scale
// dials. Same contract as inside Run: empty result means healthy OR not
// provable (TUN down, probe unwired), never "checked and fine".
func TUNPlaneCheck(cfg *config.Config, sys System) []Finding {
	return checkTUNTCPPlane(cfg, sys)
}

// checkTUNTCPPlane reports the one tunnel failure every other surface in the
// pilot reads as healthy: TCP entering sing-box's TUN never completes while UDP
// through the same TUN keeps working (B133).
//
// Everything else stays green while this is true — sing-box is running, its
// clash-api answers, its HTTP inbound serves CONNECT in well under a second, the
// guards see a live process — because all of those ride paths that do not cross
// the TUN's TCP redirect. What breaks is every application that dials TCP
// without a local proxy, and its symptom ("ssh hangs", "git clone hangs") names
// the application, never the tunnel. Measured on this box 2026-07-27 and again
// 2026-08-09: UDP to the TUN peer answers in milliseconds, TCP to the same
// address and port never connects, and CONNECT through the bridge is fine.
//
// WARN, not ERROR: the pilot keeps serving every consumer that goes through the
// bridge or a proxy inbound, and pre-flight must not refuse to start the tool
// that diagnoses this. Silent when the TUN is not up, when the probe is not
// wired, and when both legs fail — the last one because "nothing answers at the
// derived peer" means the tunnel is down or the address was never right, and
// both of those are somebody else's finding (see tunprobe's package doc).
func checkTUNTCPPlane(cfg *config.Config, sys System) []Finding {
	if cfg == nil || sys.TUNPlane == nil || sys.Adapters == nil {
		return nil
	}
	iface := strings.TrimSpace(cfg.SingBox.TUNInterface)
	if iface == "" || !tunAdapterUp(sys.Adapters(), iface) {
		return nil
	}
	peer, ok := tunprobe.PeerAddress(sbgen.TUNAddress())
	if !ok {
		return nil
	}

	timeout := tunprobe.DefaultTimeout
	ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Second)
	defer cancel()
	res := sys.TUNPlane(ctx, peer, timeout)
	if !res.TCPPlaneDead() {
		return nil
	}

	// The cause is carried into the message because the two failures point at
	// different places: silence means the SYN never reached sing-box, a RST
	// means something answered and said no.
	detail := "no answer"
	if res.Cause == tunprobe.CauseRefused {
		detail = "connection refused"
	}

	// Root cause found 2026-09-02 (B133.root): with the `system` stack every
	// TCP flow entering the TUN is re-injected as an inbound connection from
	// the TUN peer to sing-box's forwarder listener on the TUN adapter — so it
	// is subject to the Windows Firewall profile that adapter sits in. A
	// profile in "block all inbound, allowed apps included" mode drops that
	// SYN before sing-box ever sees it; UDP rides outbound flow state and
	// keeps working, which is exactly the two-plane split this check detects.
	// When the registry facts prove that configuration, the finding names it
	// and the CTA becomes the fix instead of the workaround.
	if cat, ok := tunShieldCause(cfg, sys, iface); ok {
		msg := fmt.Sprintf(
			"sing-box TUN %q answers UDP at %s:53 in-process but TCP to the same address never connects (%s) — Windows Firewall %s profile is set to block ALL inbound connections (allowed apps included) and the TUN's network sits in that profile; with tun_stack: system every TCP flow reaches sing-box as an inbound connection on the adapter, so the firewall drops each SYN before sing-box sees it, while UDP rides outbound state and survives",
			iface, peer, detail, cat)
		var fix string
		if cat == winnet.NetworkCategoryPublic {
			fix = fmt.Sprintf("move the TUN's network out of the shielded profile: Set-NetConnectionProfile -InterfaceAlias %q -NetworkCategory Private (elevated PowerShell; takes effect at once, no restart)", iface)
		} else {
			fix = fmt.Sprintf("allow inbound rules in that profile again: Set-NetFirewallProfile -Profile %s -AllowInboundRules True (elevated PowerShell; takes effect at once, no restart)", cat)
		}
		suggestion := fix + " — or set singbox.tun_stack: mixed and apply with a routing-owner restart [o] so TCP stays inside sing-box and never crosses the firewall; see USERGUIDE.md#tun-tcp-dead"
		return []Finding{{
			Level:      LevelWarn,
			Field:      "tun.tcp",
			Message:    msg,
			Suggestion: suggestion,
		}}
	}

	msg := fmt.Sprintf(
		"sing-box TUN %q answers UDP at %s:53 in-process but TCP to the same address never connects (%s) — applications that dial TCP without a local proxy have no connectivity through the tunnel",
		iface, peer, detail)

	bridge := fmt.Sprintf("127.0.0.1:%d", bridgePortFromConfig(cfg))
	// Deliberately not "restart sing-box": a restart was tried against this
	// exact symptom on 2026-07-27 and did not clear it, and a call to action
	// that is known not to work costs more trust than it saves. The two
	// workarounds below are the ones actually used on this machine.
	suggestion := fmt.Sprintf(
		"point the affected app at the egress bridge (%s) or add its host to singbox.admin_bypass_hosts so it leaves the TUN — see USERGUIDE.md#tun-tcp-dead; "+
			"check the Windows Firewall profile of the TUN adapter (Get-NetConnectionProfile / Get-NetFirewallProfile: AllowInboundRules), and to test whether the system-stack redirect is what broke, set singbox.tun_stack: mixed for one restart (B24)",
		bridge)

	return []Finding{{
		Level:      LevelWarn,
		Field:      "tun.tcp",
		Message:    msg,
		Suggestion: suggestion,
	}}
}

// tunShieldCause reports the firewall profile to blame for a dead TCP plane
// when — and only when — the facts prove it: the generated stack is `system`
// (the only stack whose TCP path crosses the firewall's inbound layers), the
// TUN adapter's network category is known, and that profile is enabled with
// "block all inbound" on. Anything unknown yields ok=false and the generic
// finding stands; an explanation the facts do not support is worse than none.
func tunShieldCause(cfg *config.Config, sys System, iface string) (winnet.NetworkCategory, bool) {
	if sys.NetworkCategory == nil || sys.FirewallProfiles == nil {
		return 0, false
	}
	if !tunStackCrossesFirewall(cfg) {
		return 0, false
	}
	cat, ok := sys.NetworkCategory(iface)
	if !ok {
		return 0, false
	}
	profile, ok := sys.FirewallProfiles()[cat]
	if !ok || !profile.Enabled || !profile.BlockAllInbound {
		return 0, false
	}
	return cat, true
}

// tunStackCrossesFirewall is true when the TUN the pilot generated uses the
// `system` stack. gvisor and mixed terminate TCP inside sing-box and never
// present an inbound connection to Windows; in manual mode the stack lives in
// the user's JSON and is not known here, so no attribution is attempted.
func tunStackCrossesFirewall(cfg *config.Config) bool {
	if cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		return false
	}
	return sbgen.EffectiveTUNStack(cfg) == config.TUNStackSystem
}

// tunAdapterUp reports whether the pilot's own TUN adapter is present and up.
// Matched on the configured interface name (singbox.tun_interface is the
// auto-mode source of truth and is what sing-box passes to the driver), against
// both Name and Description so a renamed or localized alias still hits.
func tunAdapterUp(adapters []discover.Adapter, iface string) bool {
	want := strings.ToLower(strings.TrimSpace(iface))
	if want == "" {
		return false
	}
	for _, a := range adapters {
		if !a.Up {
			continue
		}
		if strings.Contains(strings.ToLower(a.Name+" "+a.Description), want) {
			return true
		}
	}
	return false
}
