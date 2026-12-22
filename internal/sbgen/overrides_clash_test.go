package sbgen

import (
	"testing"

	"singbox-watchdog/internal/config"
)

func clashController(root map[string]any) (string, bool) {
	exp, _ := root["experimental"].(map[string]any)
	if exp == nil {
		return "", false
	}
	clash, _ := exp["clash_api"].(map[string]any)
	if clash == nil {
		return "", false
	}
	s, ok := clash["external_controller"].(string)
	return s, ok
}

func withClash(controller string) map[string]any {
	return map[string]any{
		"experimental": map[string]any{"clash_api": map[string]any{"external_controller": controller}},
		"route":        map[string]any{"rules": []any{}},
	}
}

func wantClash() map[string]any {
	return map[string]any{"clash_api": map[string]any{"external_controller": "127.0.0.1:9090"}}
}

// A patch that removes clash_api must be undone — AGENTS invariant: patches may
// relocate/harden the controller but must NOT disable it (transparency panels
// read from it).
func TestApplyOverrides_PatchRemovingClashAPIIsReAsserted(t *testing.T) {
	ov := config.Overrides{Patches: []config.JSONPatchOp{{Op: "remove", Path: "/experimental/clash_api"}}}
	out, err := applyOverrides(withClash("127.0.0.1:9090"), ov, wantClash())
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	if ctrl, ok := clashController(out); !ok || ctrl != "127.0.0.1:9090" {
		t.Fatalf("clash_api must be re-asserted after a remove patch, got %q ok=%v", ctrl, ok)
	}
}

func TestApplyOverrides_PatchRemovingWholeExperimentalReAsserts(t *testing.T) {
	ov := config.Overrides{Patches: []config.JSONPatchOp{{Op: "remove", Path: "/experimental"}}}
	out, err := applyOverrides(withClash("127.0.0.1:9090"), ov, wantClash())
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	if ctrl, ok := clashController(out); !ok || ctrl != "127.0.0.1:9090" {
		t.Fatalf("clash_api restored after removing whole experimental, got %q ok=%v", ctrl, ok)
	}
}

// Relocation (different loopback port) and hardening (secret) are explicitly
// allowed — ensureClashAPI must leave them intact, not force back to 9090.
func TestEnsureClashAPI_RelocationAndHardeningLeftIntact(t *testing.T) {
	root := map[string]any{"experimental": map[string]any{"clash_api": map[string]any{
		"external_controller": "127.0.0.1:9099", "secret": "s3cr3t",
	}}}
	out := ensureClashAPI(root, wantClash())
	clash := out["experimental"].(map[string]any)["clash_api"].(map[string]any)
	if clash["external_controller"] != "127.0.0.1:9099" {
		t.Errorf("relocation must be preserved, got %v", clash["external_controller"])
	}
	if clash["secret"] != "s3cr3t" {
		t.Errorf("hardening (secret) must be preserved, got %v", clash["secret"])
	}
}

// A patch that left clash_api present but stripped external_controller counts as
// disabling — restore the generator's block.
func TestEnsureClashAPI_EmptyControllerRestored(t *testing.T) {
	root := map[string]any{"experimental": map[string]any{"clash_api": map[string]any{"secret": "x"}}}
	out := ensureClashAPI(root, wantClash())
	if ctrl, ok := clashController(out); !ok || ctrl != "127.0.0.1:9090" {
		t.Errorf("clash_api without external_controller must be restored, got %q ok=%v", ctrl, ok)
	}
}

// want=nil means buildExperimental returned nil (clash_api disabled in config):
// do NOT force it on.
func TestEnsureClashAPI_DisabledInConfigNotForcedOn(t *testing.T) {
	if _, ok := clashController(ensureClashAPI(map[string]any{"experimental": map[string]any{}}, nil)); ok {
		t.Error("clash_api must NOT be forced on when config disabled it (want=nil)")
	}
	if _, ok := clashController(ensureClashAPI(map[string]any{}, map[string]any{})); ok {
		t.Error("want without a clash_api key must not inject one")
	}
}
