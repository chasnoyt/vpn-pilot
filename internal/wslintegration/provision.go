// Package wslintegration builds the one-shot plan that routes a WSL2 distro's
// egress through the vpn-pilot egress bridge (B114, Managed Egress track ME.3).
//
// On Windows 10 WSL2 runs in a separate NAT'd VM whose egress does NOT traverse
// sing-box's TUN (Windows 11's "mirrored" networking mode is unavailable), so a
// WSL git/apt/curl bypasses the VPN. The fix — proven by hand 2026-06-30 — is to
// point WSL's CLI proxy at the host egress bridge (:18080), open a firewall path
// scoped to the WSL subnet, and drop a proxy shim into the distro.
//
// This file is DATA ONLY: it constructs the firewall command, the /etc/profile.d
// shim content, and the verify command as strings so the UI can show exactly
// what would run and tests can pin the recipe. Nothing here executes. Applying
// the plan (running the firewall change + writing into the distro) is a
// separate, gated step — those actions touch the live host firewall and the WSL
// filesystem and must be user-triggered, never a background reconcile.
package wslintegration

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ProxyScriptPath is where the proxy shim is dropped inside the WSL distro. A
// file under /etc/profile.d is sourced by every login shell, so new WSL shells
// (and tools they spawn) pick up the proxy without per-user edits.
const ProxyScriptPath = "/etc/profile.d/vpn-pilot-proxy.sh"

// proxyScriptMarker tags the shim so a later "disable" can find and remove
// exactly this file's content without disturbing user edits.
const proxyScriptMarker = "# managed by vpn-pilot (B114 WSL egress integration)"

// Plan is the set of one-shot actions that route one WSL2 distro through the
// egress bridge, built from the live WSL network facts. Pure data — see the
// package doc: nothing here runs.
type Plan struct {
	Distro     string // WSL distro name, e.g. "Ubuntu" (display only)
	GatewayIP  string // host-side WSL gateway = vEthernet (WSL) IP, e.g. "172.24.160.1"
	Subnet     string // WSL subnet CIDR the firewall rule is scoped to, e.g. "172.24.160.0/20"
	BridgePort int    // the pilot egress bridge port on the host, e.g. 18080
}

// RuleName is the firewall rule DisplayName; port-qualified so multiple bridges
// (or a port change) never collide and removal is unambiguous.
func (p Plan) RuleName() string {
	return "vpn-pilot WSL egress " + strconv.Itoa(p.BridgePort)
}

// FirewallAllowCommand is the PowerShell that opens the scoped inbound path:
// only the WSL subnet may reach the bridge port, and only on the WSL gateway IP
// — never the LAN. Must run elevated. Mirrors the proven recipe (USERGUIDE#wsl-egress).
func (p Plan) FirewallAllowCommand() string {
	return fmt.Sprintf(
		`New-NetFirewallRule -DisplayName %q -Direction Inbound -Action Allow -Protocol TCP -LocalPort %d -LocalAddress %s -RemoteAddress %s -Profile Any`,
		p.RuleName(), p.BridgePort, p.GatewayIP, p.Subnet)
}

// FirewallRemoveCommand reverses FirewallAllowCommand (the "disable" half).
func (p Plan) FirewallRemoveCommand() string {
	return fmt.Sprintf(`Remove-NetFirewallRule -DisplayName %q`, p.RuleName())
}

// ProxyScript is the /etc/profile.d shim content. The gateway is resolved
// DYNAMICALLY at shell start (`ip route` default gateway), not baked in, so the
// shim survives WSL gateway-IP churn across reboots. no_proxy keeps loopback and
// private ranges direct.
func (p Plan) ProxyScript() string {
	return strings.Join([]string{
		proxyScriptMarker,
		"# Routes WSL CLI egress (curl/git/apt/pip) through the vpn-pilot host bridge.",
		fmt.Sprintf(`export http_proxy="http://$(ip route show default | awk '{print $3}'):%d"`, p.BridgePort),
		`export https_proxy="$http_proxy"`,
		`export no_proxy="localhost,127.0.0.1,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"`,
		"",
	}, "\n")
}

// VerifyCommand is the in-WSL curl that proves egress now rides the bridge —
// a 200 means WSL reached the internet through the host tunnel.
func (p Plan) VerifyCommand() string {
	return fmt.Sprintf(
		`curl -x "http://%s:%d" -sS -o /dev/null -w '%%{http_code}\n' --max-time 15 https://github.com`,
		p.GatewayIP, p.BridgePort)
}

// Checklist renders the plan as ordered human steps for the doctor finding /
// Control-tab action to surface (INFO context; the actual [key] Apply is gated).
func (p Plan) Checklist() []string {
	return []string{
		fmt.Sprintf("1. [host, elevated] open the firewall path (WSL subnet only): %s", p.FirewallAllowCommand()),
		fmt.Sprintf("2. [WSL:%s] write %s with the proxy shim (login shells pick it up)", p.Distro, ProxyScriptPath),
		fmt.Sprintf("3. [config] scope the bridge to this subnet before it binds a reachable address: egress_bridge.allow_from: [\"%s\"] (a non-loopback listener without it is refused at load - the bridge has no auth of its own)", p.Subnet),
		fmt.Sprintf("4. verify inside WSL: %s  (expect 200)", p.VerifyCommand()),
	}
}

// NewPlan builds a Plan from the WSL gateway IP, its subnet prefix length, the
// bridge port, and the distro name. Returns ok=false if gatewayIP is not a valid
// IPv4 address (the subnet cannot be derived).
func NewPlan(gatewayIP string, prefixLen, bridgePort int, distro string) (Plan, bool) {
	subnet, ok := SubnetFromGateway(gatewayIP, prefixLen)
	if !ok {
		return Plan{}, false
	}
	return Plan{
		Distro:     distro,
		GatewayIP:  gatewayIP,
		Subnet:     subnet,
		BridgePort: bridgePort,
	}, true
}

// SubnetFromGateway derives the WSL subnet CIDR from the gateway IP and prefix
// length (WSL2 uses a /20 by default), e.g. ("172.24.160.1", 20) -> "172.24.160.0/20".
// Returns ok=false for a non-IPv4 gateway or an out-of-range prefix.
func SubnetFromGateway(gatewayIP string, prefixLen int) (string, bool) {
	if prefixLen < 0 || prefixLen > 32 {
		return "", false
	}
	ip := net.ParseIP(strings.TrimSpace(gatewayIP)).To4()
	if ip == nil {
		return "", false
	}
	network := ip.Mask(net.CIDRMask(prefixLen, 32))
	return fmt.Sprintf("%s/%d", network.String(), prefixLen), true
}
