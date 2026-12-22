package config

import (
	"strings"
	"testing"
)

func nrptGateYAML(exe, rule string) string {
	return `singbox:
  path: "` + exe + `"
  config_mode: auto
clients:
  ovpn:
    run_by: user
    type: tunnel
    adapter: "OpenVPN TAP-Windows6"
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
nrpt:
  rules:
` + rule
}

func TestLoad_NRPTClientGateParses(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, nrptGateYAML(exe, `    - namespace: .corp.example
      name_servers: [172.19.0.2, 192.0.2.52, 192.0.2.53]
      client: ovpn
      client_name_servers: [192.0.2.52, 192.0.2.53]
`)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	r := cfg.NRPT.Rules[0]
	if r.Client != "ovpn" || len(r.ClientNameServers) != 2 {
		t.Fatalf("rule = %+v", r)
	}
	if got := strings.Join(r.GatedNameServers(), ","); got != "172.19.0.2" {
		t.Fatalf("GatedNameServers = %q, want 172.19.0.2", got)
	}
	plain := NRPTRule{Namespace: ".x", NameServers: []string{"a", "b"}}
	if got := strings.Join(plain.GatedNameServers(), ","); got != "a,b" {
		t.Fatalf("ungated rule GatedNameServers = %q, want a,b", got)
	}
}

func TestLoad_NRPTClientGateRejectsInvalidShapes(t *testing.T) {
	exe := execPath(t)
	cases := []struct {
		name    string
		rule    string
		wantErr string
	}{
		{"unknown client", "    - namespace: .corp.example\n      name_servers: [172.19.0.2, 192.0.2.52]\n      client: ghost\n      client_name_servers: [192.0.2.52]\n", "is not a declared client"},
		{"gated servers without client", "    - namespace: .corp.example\n      name_servers: [172.19.0.2, 192.0.2.52]\n      client_name_servers: [192.0.2.52]\n", "needs nrpt.rules[0].client"},
		{"client without gated servers", "    - namespace: .corp.example\n      name_servers: [172.19.0.2, 192.0.2.52]\n      client: ovpn\n", "client_name_servers is required"},
		{"gated server not in list", "    - namespace: .corp.example\n      name_servers: [172.19.0.2]\n      client: ovpn\n      client_name_servers: [192.0.2.52]\n", "is not in nrpt.rules[0].name_servers"},
		{"everything gated", "    - namespace: .corp.example\n      name_servers: [192.0.2.52]\n      client: ovpn\n      client_name_servers: [192.0.2.52]\n", "at least one server"},
		{"unknown key", "    - namespace: .corp.example\n      name_servers: [172.19.0.2]\n      gate: ovpn\n", "gate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := Load(writeYAML(t, nrptGateYAML(exe, tc.rule)))
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

// The gate rides the fail-closed verdict, so it needs block mode.
func TestLoad_NRPTClientGateRequiresBlockMode(t *testing.T) {
	exe := execPath(t)
	yaml := strings.Replace(nrptGateYAML(exe, `    - namespace: .corp.example
      name_servers: [172.19.0.2, 192.0.2.52]
      client: ovpn
      client_name_servers: [192.0.2.52]
`), "on_client_down: block", "on_client_down: pass", 1)
	_, _, err := Load(writeYAML(t, yaml))
	if err == nil || !strings.Contains(err.Error(), "requires routing.on_client_down: block") {
		t.Fatalf("Load error = %v, want block-mode-required error", err)
	}
}
