package config

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// killswitchYAML: a tunnel client whose server handshake rides a policy exit,
// a proxy client, and one routing rule under test.
func killswitchYAML(exe, rule string) string {
	return `singbox:
  path: "` + exe + `"
  config_mode: auto
  overrides:
    extra_outbounds:
      - { type: direct, tag: home-exit }
clients:
  corp:
    run_by: user
    type: tunnel
    adapter: "Example Adapter"
  proxy:
    run_by: user
    type: proxy
    port: 3067
profiles:
  p: [corp, proxy]
default_profile: p
routing:
  default: direct
  rules:
` + rule + `
`
}

func TestLoad_KillswitchRuleParses(t *testing.T) {
	cfg, warnings, err := Load(writeYAML(t, killswitchYAML(execPath(t), `    - match: { ip_cidr: [192.0.2.10/32, 198.51.100.7] }
      outbound: tag:home-exit
      killswitch: true`)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.Routing.Rules[0].Killswitch {
		t.Fatal("routing.rules[0].killswitch = false, want true")
	}
	for _, w := range warnings {
		if strings.Contains(w, "killswitch") {
			t.Fatalf("unexpected killswitch warning for a pure ip_cidr rule: %q", w)
		}
	}
	got := KillswitchPrefixes(cfg.Routing.Rules[0].Match)
	want := []netip.Prefix{netip.MustParsePrefix("192.0.2.10/32"), netip.MustParsePrefix("198.51.100.7/32")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("KillswitchPrefixes = %v, want %v", got, want)
	}
}

func TestLoad_KillswitchRejectsRoutesTheFirewallWouldBlock(t *testing.T) {
	cases := map[string]struct{ rule, want string }{
		"no ipv4 network": {`    - match: { domain_suffix: [vpn.example] }
      outbound: tag:home-exit
      killswitch: true`, "needs at least one IPv4 entry"},
		"direct": {`    - match: { ip_cidr: [192.0.2.10/32] }
      outbound: direct
      killswitch: true`, "outbound direct"},
		"tunnel client": {`    - match: { ip_cidr: [192.0.2.10/32] }
      outbound: via:corp
      killswitch: true`, `tunnel client "corp"`},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := Load(writeYAML(t, killswitchYAML(execPath(t), tc.rule)))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load err = %v, want it to mention %q", err, tc.want)
			}
		})
	}
}

// A proxy client's own upstream never dials the protected address from this
// host, so it may carry a killswitch rule; IPv6 entries and extra match
// fields are accepted with a warning that names what the firewall covers.
func TestLoad_KillswitchViaProxyWarnsAboutCoverage(t *testing.T) {
	_, warnings, err := Load(writeYAML(t, killswitchYAML(execPath(t), `    - match: { ip_cidr: [192.0.2.10/32, "2001:db8::1/128"], port: [443] }
      outbound: via:proxy
      killswitch: true`)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{"2001:db8::1/128", "every port and protocol"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("warnings %q do not mention %q", joined, want)
		}
	}
}

func TestKillswitchPrefixes_MasksAndSkipsNonIPv4(t *testing.T) {
	got := KillswitchPrefixes(RouteMatch{IPCidr: []string{" 203.0.113.77/24 ", "2001:db8::/32", "not-an-ip"}})
	want := []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("KillswitchPrefixes = %v, want %v", got, want)
	}
}
