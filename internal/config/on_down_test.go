package config

import (
	"strings"
	"testing"
)

// onDownYAML is the shared fixture: fail-closed mode, one tunnel client with
// a corp resolver behind it, one proxy client, an extra outbound to fall back
// to, and a public resolver the fallback exit can reach.
func onDownYAML(exe, onDown string) string {
	return `singbox:
  path: "` + exe + `"
  config_mode: auto
  overrides:
    extra_outbounds:
      - { type: direct, tag: ru-exit }
clients:
  ovpn:
    run_by: user
    type: tunnel
    adapter: "OpenVPN TAP-Windows6"
` + onDown + `
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  p: [ovpn, karing]
default_profile: p
routing:
  on_client_down: block
  default: via:karing
  rules:
    - match: { domain_suffix: [.corp.example] }
      outbound: via:ovpn
dns:
  servers:
    - { tag: public, address: https://1.1.1.1/dns-query, via: karing }
    - { tag: corp, address: 192.0.2.52, via: ovpn }
  rules:
    - { domain_suffix: [.corp.example], server: corp }
`
}

func TestLoad_OnDownParsesFallback(t *testing.T) {
	exe := execPath(t)
	cfg, warnings, err := Load(writeYAML(t, onDownYAML(exe, `    on_down:
      outbound: tag:ru-exit
      dns: public`)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	od := cfg.Clients["ovpn"].OnDown
	if od.Outbound != "tag:ru-exit" || od.DNS != "public" {
		t.Fatalf("clients.ovpn.on_down = %+v, want {tag:ru-exit public}", od)
	}
	for _, w := range warnings {
		if strings.Contains(w, "on_down") {
			t.Fatalf("unexpected on_down warning for a complete fallback: %q", w)
		}
	}
	if !cfg.Clients["karing"].OnDown.IsZero() {
		t.Fatalf("clients.karing.on_down = %+v, want zero", cfg.Clients["karing"].OnDown)
	}
}

// A fallback to another client resolves like any via: reference.
func TestLoad_OnDownAcceptsViaOtherClient(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, onDownYAML(exe, `    on_down:
      outbound: via:karing
      dns: public`)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if got := cfg.Clients["ovpn"].OnDown.Outbound; got != "via:karing" {
		t.Fatalf("outbound = %q, want via:karing", got)
	}
}

// Half a fallback is worth a warning, not a refusal: routes fall back, but
// the names bound to the dead client's resolver keep failing.
func TestLoad_OnDownWithoutDNSWarnsWhenServersRideTheClient(t *testing.T) {
	exe := execPath(t)
	_, warnings, err := Load(writeYAML(t, onDownYAML(exe, `    on_down:
      outbound: tag:ru-exit`)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var saw bool
	for _, w := range warnings {
		if strings.Contains(w, "clients.ovpn.on_down.dns is unset") && strings.Contains(w, "[corp]") {
			saw = true
		}
	}
	if !saw {
		t.Fatalf("warnings = %q, want the on_down.dns-unset warning naming the corp server", warnings)
	}
}

func TestLoad_OnDownRejectsInvalidShapes(t *testing.T) {
	exe := execPath(t)
	cases := []struct {
		name    string
		onDown  string
		wantErr string
	}{
		{"direct", "    on_down:\n      outbound: direct", "outbound = direct is not allowed"},
		{"block", "    on_down:\n      outbound: block", "outbound = block is what happens without on_down"},
		{"self", "    on_down:\n      outbound: via:ovpn", "points the client at itself"},
		{"unknown tag", "    on_down:\n      outbound: tag:nope", "unknown singbox.overrides.extra_outbounds tag"},
		{"unknown client", "    on_down:\n      outbound: via:ghost", "unknown client"},
		{"dns without outbound", "    on_down:\n      dns: public", "outbound is required"},
		{"unknown dns", "    on_down:\n      outbound: tag:ru-exit\n      dns: nope", "does not match any dns.servers[].tag"},
		{"dns behind the client", "    on_down:\n      outbound: tag:ru-exit\n      dns: corp", "is itself reached via ovpn"},
		{"unknown key", "    on_down:\n      outbound: tag:ru-exit\n      exit: yes", "exit"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Load(writeYAML(t, onDownYAML(exe, tc.onDown)))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

// Without block mode there is no selector to flip, so a fallback would be a
// promise nobody keeps.
func TestLoad_OnDownRequiresBlockMode(t *testing.T) {
	exe := execPath(t)
	yaml := strings.Replace(onDownYAML(exe, `    on_down:
      outbound: tag:ru-exit
      dns: public`), "on_client_down: block", "on_client_down: pass", 1)
	_, _, err := Load(writeYAML(t, yaml))
	if err == nil || !strings.Contains(err.Error(), "requires routing.on_client_down: block") {
		t.Fatalf("Load error = %v, want block-mode-required error", err)
	}
}
