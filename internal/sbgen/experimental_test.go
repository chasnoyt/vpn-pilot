package sbgen

import (
	"testing"

	"singbox-watchdog/internal/config"
)

func TestBuildExperimental_DefaultEnabled(t *testing.T) {
	cfg := &config.Config{
		ClashAPI: config.ClashAPI{URL: config.DefaultClashAPIURL},
	}
	got := buildExperimental(cfg)
	if got == nil {
		t.Fatalf("expected experimental block, got nil")
	}
	clash, ok := got["clash_api"].(map[string]any)
	if !ok {
		t.Fatalf("clash_api missing or wrong type: %#v", got)
	}
	if clash["external_controller"] != "127.0.0.1:9090" {
		t.Errorf("external_controller = %v, want 127.0.0.1:9090", clash["external_controller"])
	}
	if _, hasSecret := clash["secret"]; hasSecret {
		t.Errorf("secret should be omitted when empty: %#v", clash)
	}
}

func TestBuildExperimental_ExplicitDisabled(t *testing.T) {
	disabled := false
	cfg := &config.Config{
		ClashAPI: config.ClashAPI{Enabled: &disabled, URL: config.DefaultClashAPIURL},
	}
	if got := buildExperimental(cfg); got != nil {
		t.Errorf("expected nil for disabled, got %#v", got)
	}
}

func TestBuildExperimental_NilEnabledTreatedAsTrue(t *testing.T) {
	cfg := &config.Config{
		ClashAPI: config.ClashAPI{URL: "http://127.0.0.1:9090"},
	}
	got := buildExperimental(cfg)
	if got == nil {
		t.Fatalf("nil Enabled should default to true")
	}
}

func TestBuildExperimental_EmptyURL(t *testing.T) {
	cfg := &config.Config{
		ClashAPI: config.ClashAPI{URL: ""},
	}
	if got := buildExperimental(cfg); got != nil {
		t.Errorf("empty URL should suppress emission, got %#v", got)
	}
}

func TestBuildExperimental_HostPortOnly(t *testing.T) {
	cfg := &config.Config{
		ClashAPI: config.ClashAPI{URL: "0.0.0.0:9095"},
	}
	got := buildExperimental(cfg)
	clash := got["clash_api"].(map[string]any)
	if clash["external_controller"] != "0.0.0.0:9095" {
		t.Errorf("external_controller = %v", clash["external_controller"])
	}
}

func TestBuildExperimental_WithSecret(t *testing.T) {
	cfg := &config.Config{
		ClashAPI: config.ClashAPI{URL: config.DefaultClashAPIURL, Secret: "supersecret"},
	}
	got := buildExperimental(cfg)
	clash := got["clash_api"].(map[string]any)
	if clash["secret"] != "supersecret" {
		t.Errorf("secret = %v, want supersecret", clash["secret"])
	}
}

func TestBuildExperimental_WhitespaceOnlySecret(t *testing.T) {
	cfg := &config.Config{
		ClashAPI: config.ClashAPI{URL: config.DefaultClashAPIURL, Secret: "   "},
	}
	got := buildExperimental(cfg)
	clash := got["clash_api"].(map[string]any)
	if _, has := clash["secret"]; has {
		t.Errorf("whitespace-only secret should be omitted: %#v", clash)
	}
}

func TestBuild_EmitsExperimentalForDefault(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "p", []string{"ac-corp"})
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	exp, ok := out["experimental"].(map[string]any)
	if !ok {
		t.Fatalf("experimental block missing: %#v", out["experimental"])
	}
	if _, ok := exp["clash_api"].(map[string]any); !ok {
		t.Fatalf("clash_api missing: %#v", exp)
	}
}

func TestBuild_OmitsExperimentalWhenDisabled(t *testing.T) {
	disabled := false
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "p", []string{"ac-corp"})
	cfg.ClashAPI = config.ClashAPI{Enabled: &disabled}
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	if _, has := out["experimental"]; has {
		t.Errorf("experimental should be omitted when disabled: %#v", out["experimental"])
	}
}
