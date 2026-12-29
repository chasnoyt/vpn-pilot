// Package killswitch keeps one Windows Firewall rule that makes the IPv4
// networks of routing rules marked `killswitch: true` reachable only through
// the sing-box TUN (B264).
//
// Why: a VPN client whose server handshake the routing sends to a policy exit
// (tag:home-exit and the like) still dials that server itself. While sing-box
// runs, the dial enters the TUN and leaves through the exit. While sing-box is
// restarting, has crashed, or the pilot is not running at all, the same dial
// takes the raw uplink and shows the server the real address the exit was
// meant to hide. Some VPN agents do this unasked: they probe their gateway on
// every network change, whether the pilot runs or not.
//
// How: one outbound Block rule, any program, any protocol, remote = the
// protected networks, local = every IPv4 address except the TUN block. A dial
// routed into the TUN carries the TUN address as its source and passes; the
// same dial over Wi-Fi or Ethernet carries the uplink address and is blocked.
// sing-box itself reaches these networks only through the exit, so it never
// trips the rule (config.validateKillswitchRule refuses routes that would).
//
// The rule outlives the pilot on purpose. It is checked on every start and
// every applied config switch, rewritten only when it differs from the config
// (or carries a condition that narrows it), and removed when the active config
// marks no rule killswitch: true. Removal by hand:
//
//	netsh advfirewall firewall delete rule name=vpn-pilot-killswitch
package killswitch

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"singbox-watchdog/internal/config"
)

// RuleName names the single firewall rule this package owns. No spaces, so
// the netsh command line needs no quoting of the name.
const RuleName = "vpn-pilot-killswitch"

const ruleDescription = "vpn-pilot: these networks are reachable only through the sing-box TUN, never over the raw uplink, also while vpn-pilot is down. Owned by vpn-pilot (routing.rules[].killswitch)."

// Log levels, mirroring the other host guards.
const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

// LogFn receives one line per decision.
type LogFn func(level, msg string)

// Settings is the rule the active config asks for. Zero Endpoints = no rule.
type Settings struct {
	Endpoints []string // masked IPv4 prefixes, sorted, e.g. 192.0.2.10/32
	LocalIP   string   // netsh localip value: every IPv4 address outside the TUN block
}

// SettingsForConfig collects the killswitch networks of the active config.
// tunCIDR is the sing-box TUN address block (sbgen.TUNAddress()).
func SettingsForConfig(cfg *config.Config, tunCIDR string) (Settings, error) {
	var s Settings
	if cfg == nil || cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		return s, nil
	}
	seen := map[netip.Prefix]bool{}
	var prefixes []netip.Prefix
	for _, r := range cfg.Routing.Rules {
		if !r.Killswitch {
			continue
		}
		for _, p := range config.KillswitchPrefixes(r.Match) {
			if !seen[p] {
				seen[p] = true
				prefixes = append(prefixes, p)
			}
		}
	}
	if len(prefixes) == 0 {
		return s, nil
	}
	sort.Slice(prefixes, func(i, j int) bool {
		if c := prefixes[i].Addr().Compare(prefixes[j].Addr()); c != 0 {
			return c < 0
		}
		return prefixes[i].Bits() < prefixes[j].Bits()
	})
	for _, p := range prefixes {
		s.Endpoints = append(s.Endpoints, p.String())
	}
	local, err := OutsideRanges(tunCIDR)
	if err != nil {
		return s, err
	}
	s.LocalIP = local
	return s, nil
}

// OutsideRanges renders every IPv4 address outside the given block as netsh
// address ranges: "0.0.0.0-198.51.100.3,198.51.100.8-255.255.255.255" for
// 198.51.100.5/30.
func OutsideRanges(cidr string) (string, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
	if err != nil || !p.Addr().Is4() {
		return "", fmt.Errorf("killswitch: TUN address %q is not an IPv4 CIDR", cidr)
	}
	p = p.Masked()
	first := p.Addr()
	last := lastAddr(p)
	var parts []string
	if first != netip.AddrFrom4([4]byte{0, 0, 0, 0}) {
		parts = append(parts, "0.0.0.0-"+first.Prev().String())
	}
	if last != netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		parts = append(parts, last.Next().String()+"-255.255.255.255")
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("killswitch: TUN address %q covers the whole IPv4 space", cidr)
	}
	return strings.Join(parts, ","), nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	host := 32 - p.Bits()
	for i := 3; i >= 0 && host > 0; i-- {
		n := host
		if n > 8 {
			n = 8
		}
		b[i] |= byte(1<<n - 1)
		host -= n
	}
	return netip.AddrFrom4(b)
}

// Installed is one firewall rule named RuleName as the policy store holds it.
type Installed struct {
	Action, Active, Dir string
	Remote, Local       []string
	// Extra lists the store keys outside the ones the guard writes (App,
	// IFType, Protocol, ports, Profile…): any of them narrows the block.
	Extra []string
}

func (r Installed) enforcing() bool {
	return strings.EqualFold(r.Action, "Block") && strings.EqualFold(r.Active, "TRUE") && strings.EqualFold(r.Dir, "Out")
}

// matches reports whether the rule already blocks exactly what s asks for,
// with no condition narrowing it. Any doubt (an address form it cannot
// read) answers false, so the guard rewrites the rule as before.
func (r Installed) matches(s Settings) bool {
	return r.enforcing() && len(r.Extra) == 0 &&
		sameRanges(r.Remote, s.Endpoints) && sameRanges(r.Local, strings.Split(s.LocalIP, ","))
}

// sameRanges compares two address lists as sets of IPv4 ranges, whatever
// form each side uses: the store keeps "192.0.2.10" where the config says
// "192.0.2.10/32".
func sameRanges(a, b []string) bool {
	ra, ok := toRanges(a)
	if !ok {
		return false
	}
	rb, ok := toRanges(b)
	if !ok || len(ra) != len(rb) {
		return false
	}
	for i := range ra {
		if ra[i] != rb[i] {
			return false
		}
	}
	return true
}

type addrRange struct{ lo, hi netip.Addr }

func toRanges(list []string) ([]addrRange, bool) {
	out := make([]addrRange, 0, len(list))
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		var r addrRange
		if lo, hi, isRange := strings.Cut(s, "-"); isRange {
			a, err1 := netip.ParseAddr(lo)
			b, err2 := netip.ParseAddr(hi)
			if err1 != nil || err2 != nil || !a.Is4() || !b.Is4() {
				return nil, false
			}
			r = addrRange{a, b}
		} else if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is4() {
				return nil, false
			}
			p = p.Masked()
			r = addrRange{p.Addr(), lastAddr(p)}
		} else {
			a, err := netip.ParseAddr(s)
			if err != nil || !a.Is4() {
				return nil, false
			}
			r = addrRange{a, a}
		}
		out = append(out, r)
	}
	slices.SortFunc(out, func(x, y addrRange) int {
		if c := x.lo.Compare(y.lo); c != 0 {
			return c
		}
		return x.hi.Compare(y.hi)
	})
	return slices.Compact(out), len(out) > 0
}

// Guard applies Settings to the host firewall.
type Guard struct {
	logf LogFn
	// run executes `netsh advfirewall firewall <args>`; exit code 0 = done.
	run func(ctx context.Context, args []string) (exitCode int, output string, err error)
	// list reads the rules named RuleName from the local policy store.
	list func() ([]Installed, error)
}

// New returns a guard on the host's firewall.
func New(logf LogFn) *Guard {
	if logf == nil {
		logf = func(string, string) {}
	}
	return &Guard{logf: logf, run: runNetsh, list: listInstalled}
}

// Apply makes the host rule match s: installs or rewrites it when s names
// networks, removes it when s names none. A failure leaves whatever rule
// existed in place and logs an ERROR — the guard never weakens a working
// killswitch because it could not compute or write a new one.
func (g *Guard) Apply(ctx context.Context, s Settings) {
	installed, listErr := g.list()
	if listErr != nil {
		g.logf(LevelWarn, fmt.Sprintf("killswitch: cannot read the firewall policy store: %v", listErr))
	}
	if len(s.Endpoints) == 0 {
		if listErr != nil || len(installed) == 0 {
			return
		}
		if err := g.netsh(ctx, "delete", "rule", "name="+RuleName); err != nil {
			g.logf(LevelError, fmt.Sprintf("killswitch: could not remove firewall rule %s: %v", RuleName, err))
			return
		}
		g.logf(LevelInfo, fmt.Sprintf("killswitch: removed firewall rule %s — the active config marks no routing rule killswitch: true", RuleName))
		return
	}
	if s.LocalIP == "" {
		g.logf(LevelError, fmt.Sprintf("killswitch: no TUN address to exempt; firewall rule %s left as it was", RuleName))
		return
	}
	remote := strings.Join(s.Endpoints, ",")
	if listErr == nil && len(installed) == 1 && installed[0].matches(s) {
		// Already in place: no netsh at all. On an overloaded host a netsh
		// started here can hang past its kill, and the rewrite would log a
		// failure for a rule that was already correct.
		g.logf(LevelInfo, fmt.Sprintf("killswitch: firewall rule %s already blocks %s from every local address outside the sing-box TUN — unchanged", RuleName, remote))
		return
	}
	if listErr != nil || len(installed) > 0 {
		// Rewrite rather than edit in place: `set rule` keeps any condition
		// someone added by hand (program, interface type) that would narrow
		// the block.
		if err := g.netsh(ctx, "delete", "rule", "name="+RuleName); err != nil && listErr == nil {
			g.logf(LevelError, fmt.Sprintf("killswitch: could not replace firewall rule %s: %v", RuleName, err))
			return
		}
	}
	if err := g.netsh(ctx, "add", "rule", "name="+RuleName, "dir=out", "action=block", "enable=yes",
		"profile=any", "protocol=any", "remoteip="+remote, "localip="+s.LocalIP, "description="+ruleDescription); err != nil {
		g.logf(LevelError, fmt.Sprintf("killswitch: could not install firewall rule %s for %s: %v — these networks are reachable over the raw uplink whenever sing-box is down", RuleName, remote, err))
		return
	}
	after, err := g.list()
	if err != nil {
		g.logf(LevelWarn, fmt.Sprintf("killswitch: installed firewall rule %s for %s, but cannot read it back: %v", RuleName, remote, err))
		return
	}
	if len(after) != 1 || !after[0].matches(s) {
		g.logf(LevelError, fmt.Sprintf("killswitch: netsh accepted firewall rule %s, but the stored policy does not match the requested outbound block for %s (%d rule(s) found)", RuleName, remote, len(after)))
		return
	}
	g.logf(LevelInfo, fmt.Sprintf("killswitch: firewall rule %s blocks %s from every local address outside the sing-box TUN; it stays when the pilot stops", RuleName, remote))
}

func (g *Guard) netsh(ctx context.Context, args ...string) error {
	code, out, err := g.run(ctx, append([]string{"advfirewall", "firewall"}, args...))
	if err != nil {
		return err
	}
	if code != 0 {
		if out = printableASCII(out); out != "" {
			return fmt.Errorf("netsh exit %d: %s", code, out)
		}
		return fmt.Errorf("netsh exit %d", code)
	}
	return nil
}

// printableASCII returns s trimmed when it is plain ASCII, else "": netsh
// writes in the OEM code page, which turns localized text into mojibake.
func printableASCII(s string) string {
	s = strings.TrimSpace(s)
	for _, r := range s {
		if r > 126 || (r < 32 && r != '\n' && r != '\r' && r != '\t') {
			return ""
		}
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// parseRule reads one value of the policy store's FirewallRules key:
// "v2.30|Action=Block|Active=TRUE|Dir=Out|RA4=192.0.2.10|...|Name=...|".
// ok is false when the rule is not named RuleName.
func parseRule(data string) (Installed, bool) {
	var r Installed
	named := false
	for _, f := range strings.Split(data, "|") {
		k, v, found := strings.Cut(f, "=")
		if !found {
			continue
		}
		switch k {
		case "Name":
			named = v == RuleName
		case "Action":
			r.Action = v
		case "Active":
			r.Active = v
		case "Dir":
			r.Dir = v
		case "RA4":
			r.Remote = append(r.Remote, v)
		case "LA4":
			r.Local = append(r.Local, v)
		case "Desc", "EmbedCtxt":
			// Text only; neither narrows the block.
		default:
			r.Extra = append(r.Extra, k)
		}
	}
	return r, named
}
