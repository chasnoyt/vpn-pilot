package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoad_ProfileSwitchDefaultsRestart(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SingBox.ProfileSwitch != ProfileSwitchRestart {
		t.Fatalf("default profile_switch = %q, want restart", cfg.SingBox.ProfileSwitch)
	}
	if cfg.HotProfileSwitch() {
		t.Fatal("HotProfileSwitch() = true for default restart mode")
	}
}

func TestLoad_ProfileSwitchParsesHot(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
  profile_switch: hot
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if !cfg.HotProfileSwitch() {
		t.Fatal("HotProfileSwitch() = false, want true (auto + hot)")
	}
}

func TestLoad_ProfileSwitchRejectsInvalid(t *testing.T) {
	exe := execPath(t)
	_, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
  profile_switch: bogus
`))
	if err == nil || !strings.Contains(err.Error(), "singbox.profile_switch") {
		t.Fatalf("Load error = %v, want singbox.profile_switch validation error", err)
	}
}

func TestLoad_ProfileSwitchHotRequiresClashAPI(t *testing.T) {
	exe := execPath(t)
	_, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
  profile_switch: hot
clash_api:
  enabled: false
`))
	if err == nil || !strings.Contains(err.Error(), "clash_api") {
		t.Fatalf("Load error = %v, want hot-requires-clash_api error", err)
	}
}

func TestLoad_ManualModeIgnoresProfileSwitchWithWarning(t *testing.T) {
	exe := execPath(t)
	jsonPath := filepath.Join(t.TempDir(), "sb.json")
	if err := os.WriteFile(jsonPath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, warnings, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: manual
  config: "`+filepath.ToSlash(jsonPath)+`"
  profile_switch: hot
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.SingBox.ProfileSwitch != "" {
		t.Fatalf("manual mode must clear profile_switch, got %q", cfg.SingBox.ProfileSwitch)
	}
	if cfg.HotProfileSwitch() {
		t.Fatal("HotProfileSwitch() must be false in manual mode")
	}
	found := false
	for _, w := range warnings {
		if strings.Contains(w, "profile_switch is ignored") {
			found = true
		}
	}
	if !found {
		t.Fatalf("warnings = %v, want profile_switch-ignored warning", warnings)
	}
}

func TestProfileUnion_DeterministicOrder(t *testing.T) {
	cfg := &Config{
		Profiles: map[string][]string{
			"b": {"x", "y"},
			"a": {"y", "z"},
		},
	}
	want := []string{"y", "z", "x"} // profiles sorted (a, b), members in declared order, deduped
	for i := 0; i < 10; i++ {
		if got := cfg.ProfileUnion(); !reflect.DeepEqual(got, want) {
			t.Fatalf("ProfileUnion() = %v, want %v (iteration %d)", got, want, i)
		}
	}
}
