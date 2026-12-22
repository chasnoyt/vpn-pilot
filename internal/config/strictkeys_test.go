package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadYAML(t *testing.T, body string) error {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := Load(path)
	return err
}

// A typo in a policy knob must be a load error naming the path — the silent
// fallback to the default is exactly the failure B121 exists to kill.
func TestStrictKeys_TypoInPolicyKnobIsAConfigError(t *testing.T) {
	err := loadYAML(t, `
version: 1
singbox:
  config_mode: auto
  tun_interface: pilot-tun
  tun_strict_rout: true
`)
	if err == nil {
		t.Fatal("typo'd singbox key loaded cleanly")
	}
	if !strings.Contains(err.Error(), "singbox.tun_strict_rout") {
		t.Fatalf("error does not name the full YAML path: %v", err)
	}
	if !strings.Contains(err.Error(), `"tun_strict_route"`) {
		t.Fatalf("error does not suggest the intended key: %v", err)
	}
}

// Dynamic namespaces stay free: clients.<name> and profiles.<name> are
// user-chosen keys, only their VALUES have a schema — including the deprecated
// `mode:` alias that ClientSpec's custom unmarshaler still accepts.
func TestStrictKeys_DynamicNamespacesAndDeprecatedAliasesPass(t *testing.T) {
	err := loadYAML(t, `
version: 1
clients:
  my-weird-name:
    mode: attach
    type: proxy
    port: 3067
profiles:
  everyday: [my-weird-name]
default_profile: everyday
`)
	if err != nil {
		t.Fatalf("legal config rejected: %v", err)
	}
}

// A typo INSIDE a client block is still caught (the checker follows the
// custom unmarshaler's real schema, clientSpecYAML).
func TestStrictKeys_TypoInsideClientBlockIsCaught(t *testing.T) {
	err := loadYAML(t, `
version: 1
clients:
  karing:
    type: proxy
    prot: 3067
profiles:
  everyday: [karing]
default_profile: everyday
`)
	if err == nil {
		t.Fatal("typo'd client key loaded cleanly")
	}
	if !strings.Contains(err.Error(), "clients.karing.prot") {
		t.Fatalf("error does not name the client path: %v", err)
	}
}

// Override payloads are sing-box JSON fragments with their own schema —
// `sing-box check` owns their validation, the strict checker must not.
func TestStrictKeys_OverridePayloadsStayFreeForm(t *testing.T) {
	err := loadYAML(t, `
version: 1
singbox:
  config_mode: auto
  tun_interface: pilot-tun
  overrides:
    extra_outbounds:
      - tag: ru-exit
        type: shadowsocks
        made_up_singbox_field: whatever
`)
	if err != nil {
		t.Fatalf("free-form override payload rejected: %v", err)
	}
}

// The shipped example config is the schema's living documentation; it must
// always survive strict validation.
func TestStrictKeys_ExampleConfigPasses(t *testing.T) {
	_, warnings, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatalf("config.example.yaml failed to load: %v", err)
	}
	for _, w := range warnings {
		if strings.Contains(w, "unknown") {
			t.Fatalf("config.example.yaml produced unknown-key warning: %s", w)
		}
	}
}
