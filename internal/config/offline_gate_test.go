package config

import "testing"

func TestLoad_OfflineGateDefaultsToLink(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Supervisor.OfflineGate != OfflineGateLink {
		t.Fatalf("default offline_gate = %q, want %q", cfg.Supervisor.OfflineGate, OfflineGateLink)
	}
}

func TestLoad_OfflineGateParsesValuesAndRejectsTypos(t *testing.T) {
	exe := execPath(t)
	for _, mode := range []string{OfflineGateOff, OfflineGateObserve, OfflineGateLink, OfflineGateFull} {
		cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
supervisor:
  offline_gate: `+mode+`
`))
		if err != nil {
			t.Fatalf("Load(%s): %v", mode, err)
		}
		if cfg.Supervisor.OfflineGate != mode {
			t.Fatalf("offline_gate = %q, want %q", cfg.Supervisor.OfflineGate, mode)
		}
	}
	if _, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
supervisor:
  offline_gate: always
`)); err == nil {
		t.Fatal("expected an error for an unknown supervisor.offline_gate")
	}
}
