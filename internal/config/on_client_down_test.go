package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoad_OnClientDownDefaultsPass(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Routing.OnClientDown != OnClientDownPass {
		t.Fatalf("default routing.on_client_down = %q, want pass", cfg.Routing.OnClientDown)
	}
	// Default must keep the historical behaviour: routes stay pointed at a
	// client that is down, and no selector machinery is generated.
	if cfg.FailClosedOnClientDown() {
		t.Fatal("FailClosedOnClientDown() = true by default")
	}
}

func TestLoad_OnClientDownParsesBlock(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
routing:
  on_client_down: BLOCK
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.FailClosedOnClientDown() {
		t.Fatalf("FailClosedOnClientDown() = false for on_client_down %q", cfg.Routing.OnClientDown)
	}
}

func TestLoad_OnClientDownRejectsInvalid(t *testing.T) {
	exe := execPath(t)
	_, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
routing:
  on_client_down: direct
`))
	if err == nil || !strings.Contains(err.Error(), "routing.on_client_down") {
		t.Fatalf("Load error = %v, want routing.on_client_down validation error", err)
	}
}

// The supervisor flips the per-client selectors through the clash_api. With
// the API off there is no way to move them, and the generated config would
// then be a fail-closed shape nobody can operate.
func TestLoad_OnClientDownBlockRequiresClashAPI(t *testing.T) {
	exe := execPath(t)
	_, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
routing:
  on_client_down: block
clash_api:
  enabled: false
`))
	if err == nil || !strings.Contains(err.Error(), "clash_api") {
		t.Fatalf("Load error = %v, want block-requires-clash_api error", err)
	}
}

// Manual mode owns its sing-box JSON, so a routing knob there would be a lie.
func TestLoad_OnClientDownRejectedInManualMode(t *testing.T) {
	exe := execPath(t)
	jsonPath := filepath.Join(t.TempDir(), "sb.json")
	if err := os.WriteFile(jsonPath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: manual
  config: "`+filepath.ToSlash(jsonPath)+`"
routing:
  on_client_down: block
`))
	if err == nil || !strings.Contains(err.Error(), "auto config mode") {
		t.Fatalf("Load error = %v, want auto-config-mode-required error", err)
	}
}
