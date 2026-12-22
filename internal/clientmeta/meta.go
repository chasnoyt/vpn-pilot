package clientmeta

import (
	"fmt"
	"path/filepath"
	"strings"

	"singbox-watchdog/internal/config"
)

// DisplayName is diagnostic/UX-only. It must not be used by the generator or
// schema validation because kind is not load-bearing.
func DisplayName(name string, spec config.ClientSpec) string {
	switch config.NormalizeKind(spec.Kind) {
	case config.KindV2rayN:
		return "v2rayN"
	case config.KindKaring:
		return "Karing"
	case config.KindHiddify:
		return "Hiddify"
	case config.KindThrone:
		return "Throne"
	case config.KindHapp:
		return "Happ"
	case config.KindCisco:
		return "Cisco AnyConnect"
	case config.KindOpenVPN:
		return "OpenVPN"
	case config.KindAmneziaWG:
		return "AmneziaWG"
	default:
		return titleName(name)
	}
}

// ProxyKindMayHaveClientTUN marks GUI proxy clients that are known to expose
// their own client-side TUN/full-tunnel mode. This is a diagnostic capability,
// not routing policy.
func ProxyKindMayHaveClientTUN(kind string) bool {
	switch config.NormalizeKind(kind) {
	case config.KindV2rayN, config.KindKaring, config.KindHiddify, config.KindThrone, config.KindHapp:
		return true
	default:
		return false
	}
}

func ProxyTUNOffSuggestion(name string, spec config.ClientSpec, adapter string) string {
	display := DisplayName(name, spec)
	adapterNote := ""
	if strings.TrimSpace(adapter) != "" {
		adapterNote = fmt.Sprintf("; observed adapter %q", adapter)
	}
	return fmt.Sprintf("Turn off %s TUN mode. Keep %s system proxy ON%s. Auto-disable is not attempted without a documented safe API.",
		display, display, adapterNote)
}

func ProxyRouteOwnershipSuggestion(name string, spec config.ClientSpec) string {
	display := DisplayName(name, spec)
	return fmt.Sprintf("Turn off %s TUN mode. Keep %s system proxy ON.", display, display)
}

func ProxyDNSOwnershipIssue(name string, spec config.ClientSpec) string {
	display := DisplayName(name, spec)
	return fmt.Sprintf("DNS path: %s DNS ACTIVE outside Pilot", display)
}

func ProxyDNSOwnershipSuggestion(name string, spec config.ClientSpec) string {
	display := DisplayName(name, spec)
	return fmt.Sprintf("Turn off %s TUN mode and DNS. Keep %s system proxy ON.", display, display)
}

// KnownTUNAdapterNeedles returns case-insensitive substrings to match the
// canonical TUN/Wintun adapter Name + InterfaceDescription that GUI proxy
// clients create when their own TUN mode is on. Used by routediag's
// looksLikeClientTUN to attribute an active VPN-like adapter to a specific
// configured proxy client without false-positives from the broad
// vpnNameHeuristic.
//
// Aliases are included where the same client ships under multiple core/brand
// names — e.g. Nekoray was rebranded to Throne but the adapter still uses the
// old name on machines that upgraded; v2rayN can run either v2ray-core or
// xray-core, both of which surface in the adapter description.
//
// Empty result for clients that don't ship a client-side TUN mode.
func KnownTUNAdapterNeedles(kind string) []string {
	switch config.NormalizeKind(kind) {
	case config.KindKaring:
		return []string{"karing"}
	case config.KindV2rayN:
		return []string{"v2rayn", "v2ray", "xray"}
	case config.KindHiddify:
		return []string{"hiddify"}
	case config.KindThrone:
		return []string{"throne", "nekoray"}
	case config.KindHapp:
		return []string{"happ"}
	default:
		return nil
	}
}

func ProcessNeedles(spec config.ClientSpec) []string {
	switch config.NormalizeKind(spec.Kind) {
	case config.KindV2rayN:
		return []string{"v2rayn"}
	case config.KindKaring:
		return []string{"karing"}
	case config.KindHiddify:
		return []string{"hiddify"}
	case config.KindThrone:
		return []string{"throne", "nekoray"}
	case config.KindHapp:
		return []string{"happ"}
	default:
		return nil
	}
}

// ProcessNamesForBypass returns the canonical Windows executable filenames
// associated with a client kind, for use in sing-box `process_name` route
// rules. The list is the basis for the auto-emitted bookkeeping bypass:
// when sing-box's TUN owns the default route, traffic originating from
// these processes (control plane, broker connections, peer keepalives,
// driver agents) must NOT be intercepted and re-routed by sing-box —
// otherwise the underlying VPN client cannot maintain its tunnel.
//
// Distinct from ProcessNeedles, which returns substring needles for
// egressaudit's PID-attribution heuristic. process_name matching in
// sing-box requires full executable basenames (case-insensitive on
// Windows).
//
// Generic / empty kind returns nil — we don't know what to bypass for an
// unknown client. The auto-emit caller skips such clients.
func ProcessNamesForBypass(spec config.ClientSpec) []string {
	switch config.NormalizeKind(spec.Kind) {
	case config.KindKaring:
		return []string{"karing.exe", "karingService.exe"}
	case config.KindV2rayN:
		return []string{"v2rayN.exe", "v2rayN-With-Core.exe"}
	case config.KindHiddify:
		return []string{"HiddifyN.exe", "Hiddify.exe", "Hiddify-Daemon.exe", "HiddifyCli.exe"}
	case config.KindThrone:
		return []string{"throne.exe", "nekoray.exe", "nekobox.exe"}
	case config.KindHapp:
		// Happ's bundled Xray core is not listed: a bare "xray.exe" bypass
		// would also exempt unrelated Xray instances (v2rayN cores, standalone
		// installs) from Pilot policy. If Happ's egress runs in a child
		// xray.exe rather than in-process, users can add it via overrides.
		return []string{"Happ.exe"}
	case config.KindOpenVPN:
		// Community OpenVPN GUI/service (openvpn.exe, openvpn-gui.exe,
		// openvpnserv*.exe) AND OpenVPN Connect v3 (the official client:
		// OpenVPNConnect.exe GUI + ovpnagent.exe SYSTEM agent that carries the
		// tunnel control channel). Both are kind: openvpn — same protocol and
		// .ovpn profiles, different app build. ovpnagent.exe MUST be bypassed
		// or sing-box TUN would intercept the connection to the VPN server and
		// the OpenVPN Connect tunnel could never establish.
		return []string{
			"openvpn.exe", "openvpn-gui.exe", "openvpnserv.exe", "openvpnserv2.exe",
			"OpenVPNConnect.exe", "ovpnagent.exe",
		}
	case config.KindCisco:
		return []string{"vpncli.exe", "vpnui.exe", "vpnagent.exe"}
	case config.KindAmneziaWG:
		return []string{"amneziawg.exe", "amneziawg-gui.exe"}
	default:
		return nil
	}
}

// proxyKindsForDisambiguation is the set of GUI proxy kinds whose listening
// port can be attributed by a process-name needle. Used to break DefaultPort
// ties between clients that ship the same local proxy default.
var proxyKindsForDisambiguation = []string{
	config.KindV2rayN, config.KindKaring, config.KindHiddify,
	config.KindThrone, config.KindHapp,
}

// ProcessIdentifiesOtherProxyKind reports whether processName positively
// identifies a known GUI proxy client whose kind differs from selfKind.
//
// It exists to break the DefaultPort tie between clients that ship the same
// local proxy default: v2rayN and Happ both default to SOCKS 10808, so a 10808
// listener owned by v2rayN.exe must not also be attributed to the Happ preset.
// Port matchers fall back to DefaultPort only when the process name does not
// already name a different client.
func ProcessIdentifiesOtherProxyKind(processName, selfKind string) bool {
	process := strings.ToLower(strings.TrimSpace(processName))
	if process == "" {
		return false
	}
	self := config.NormalizeKind(selfKind)
	for _, kind := range proxyKindsForDisambiguation {
		if kind == self {
			continue
		}
		for _, needle := range ProcessNeedles(config.ClientSpec{Kind: kind}) {
			if needle != "" && strings.Contains(process, needle) {
				return true
			}
		}
	}
	return false
}

func HasReliableProcessIdentity(spec config.ClientSpec) bool {
	if strings.TrimSpace(spec.Path) != "" {
		return true
	}
	return len(ProcessNeedles(spec)) > 0
}

func TextNeedles(name string, spec config.ClientSpec) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.ToLower(strings.TrimSpace(s))
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	add(name)
	kind := config.NormalizeKind(spec.Kind)
	if kind != config.KindGeneric {
		add(kind)
	}
	add(DisplayName(name, spec))
	for _, needle := range ProcessNeedles(spec) {
		add(needle)
	}
	if spec.Path != "" {
		base := strings.ToLower(strings.TrimSuffix(filepath.Base(spec.Path), ".exe"))
		add(base)
	}
	return out
}

func titleName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "Client"
	}
	runes := []rune(name)
	return strings.ToUpper(string(runes[0])) + string(runes[1:])
}
