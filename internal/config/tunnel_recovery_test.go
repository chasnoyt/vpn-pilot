package config

import (
	"testing"
	"time"
)

func TestLoad_TunnelRecoveryDefaults(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Supervisor.TunnelRecovery != TunnelRecoveryReconnect {
		t.Fatalf("default tunnel_recovery = %q, want %q", cfg.Supervisor.TunnelRecovery, TunnelRecoveryReconnect)
	}
	if cfg.Supervisor.TunnelCheckInterval != DefaultTunnelCheckInterval {
		t.Fatalf("default tunnel_check_interval = %s, want %s", cfg.Supervisor.TunnelCheckInterval, DefaultTunnelCheckInterval)
	}
}

func TestLoad_TunnelRecoveryParsesAndRejects(t *testing.T) {
	exe := execPath(t)
	load := func(body string) (*Config, error) {
		cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
supervisor:
`+body))
		return cfg, err
	}
	cfg, err := load("  tunnel_recovery: alert\n  tunnel_check_interval: -1s\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Supervisor.TunnelRecovery != TunnelRecoveryAlert || cfg.Supervisor.TunnelCheckInterval != -time.Second {
		t.Fatalf("got recovery=%q interval=%s", cfg.Supervisor.TunnelRecovery, cfg.Supervisor.TunnelCheckInterval)
	}
	if _, err := load("  tunnel_recovery: restart\n"); err == nil {
		t.Fatal("expected an error for an unknown supervisor.tunnel_recovery")
	}
	if _, err := load("  tunnel_check_interval: 5s\n"); err == nil {
		t.Fatal("expected an error for a tunnel_check_interval below the floor")
	}
}

func TestLoad_ReconnectArgsParsed(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
clients:
  corp:
    run_by: cli
    type: tunnel
    kind: openvpn
    adapter: "TAP"
    cli: "`+exe+`"
    connect_args: ["connect"]
    disconnect_args: ["release"]
    reconnect_args: ["disconnect", "now"]
profiles:
  work: [corp]
default_profile: work
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := cfg.Clients["corp"].ReconnectArgs
	if len(got) != 2 || got[0] != "disconnect" || got[1] != "now" {
		t.Fatalf("reconnect_args = %v", got)
	}
}
