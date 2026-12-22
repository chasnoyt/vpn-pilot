package sbgen

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
)

// hotCfg builds a two-profile auto config with hot profile switching on:
// profile "work" routes through a tunnel client, profile "travel" through a
// proxy client. default_profile is "work".
func hotCfg() *config.Config {
	cfg := managedCfg(map[string]config.ClientSpec{
		"ovpn":   tunnelClient("OpenVPN TAP"),
		"karing": proxyClient(3067),
	}, "work", []string{"ovpn"})
	cfg.Profiles["travel"] = []string{"karing"}
	cfg.SingBox.ProfileSwitch = config.ProfileSwitchHot
	return cfg
}

func outboundByTag(t *testing.T, out map[string]any, tag string) map[string]any {
	t.Helper()
	obs, ok := out["outbounds"].([]map[string]any)
	if !ok {
		t.Fatalf("outbounds has type %T, want []map[string]any", out["outbounds"])
	}
	for _, ob := range obs {
		if ob["tag"] == tag {
			return ob
		}
	}
	t.Fatalf("outbound %q not found", tag)
	return nil
}

// Hot mode contract: every profile renders byte-identical JSON — the active
// egress is selector runtime state, not artifact content.
func TestRenderEffective_HotSwitchProfileInvariant(t *testing.T) {
	fixedHeader(t)
	cfg := hotCfg()
	work, err := RenderEffective(cfg, "work", nil)
	if err != nil {
		t.Fatalf("RenderEffective(work): %v", err)
	}
	travel, err := RenderEffective(cfg, "travel", nil)
	if err != nil {
		t.Fatalf("RenderEffective(travel): %v", err)
	}
	if !bytes.Equal(work, travel) {
		t.Fatalf("hot mode renders differ between profiles\n--- work ---\n%s\n--- travel ---\n%s", work, travel)
	}
	if !strings.Contains(string(work), EgressSelectorTag) {
		t.Fatalf("render does not contain the %s selector", EgressSelectorTag)
	}
}

func TestBuild_HotSwitchSelectorShape(t *testing.T) {
	cfg := hotCfg()
	out, err := Build(cfg, "travel", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	route := out["route"].(map[string]any)
	if route["final"] != EgressSelectorTag {
		t.Fatalf("route.final = %v, want %s", route["final"], EgressSelectorTag)
	}
	sel := outboundByTag(t, out, EgressSelectorTag)
	if sel["type"] != "selector" {
		t.Fatalf("selector type = %v", sel["type"])
	}
	// Union order: profiles sorted (travel, work) → karing, ovpn; then direct.
	if !sameAnyStrings(sel["outbounds"], []string{"karing", "ovpn", "direct"}) {
		t.Fatalf("selector outbounds = %v, want [karing ovpn direct]", sel["outbounds"])
	}
	// JSON default is profile-invariant: default_profile ("work") resolves to
	// its first tunnel member.
	if sel["default"] != "ovpn" {
		t.Fatalf("selector default = %v, want ovpn", sel["default"])
	}
	if sel["interrupt_exist_connections"] != true {
		t.Fatal("selector must set interrupt_exist_connections")
	}
	// Union emission: both clients' outbounds exist regardless of the profile.
	outboundByTag(t, out, "ovpn")
	outboundByTag(t, out, "karing")
}

// routing.default may name a tag outside the union (e.g. block); the selector
// must still list it so its default is resolvable.
func TestBuild_HotSwitchSelectorDefaultFollowsRoutingDefault(t *testing.T) {
	cfg := hotCfg()
	cfg.Routing.Default = "block"
	out, err := Build(cfg, "work", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	sel := outboundByTag(t, out, EgressSelectorTag)
	if sel["default"] != tagBlock {
		t.Fatalf("selector default = %v, want block", sel["default"])
	}
	if !sameAnyStrings(sel["outbounds"], []string{"karing", "ovpn", "direct", "block"}) {
		t.Fatalf("selector outbounds = %v, want [karing ovpn direct block]", sel["outbounds"])
	}
}

func TestBuild_HotSwitchSelectorClientNameCollision(t *testing.T) {
	cfg := hotCfg()
	cfg.Clients[EgressSelectorTag] = proxyClient(1234)
	if _, err := Build(cfg, "work", nil); err == nil || !strings.Contains(err.Error(), "collides") {
		t.Fatalf("Build error = %v, want selector tag collision error", err)
	}
}

// Restart mode must be untouched by the hot-switch machinery: per-profile
// outbounds, per-profile route.final, no selector anywhere.
func TestBuild_RestartModeHasNoSelector(t *testing.T) {
	cfg := hotCfg()
	cfg.SingBox.ProfileSwitch = config.ProfileSwitchRestart
	work, err := Build(cfg, "work", nil)
	if err != nil {
		t.Fatalf("Build(work): %v", err)
	}
	if final := work["route"].(map[string]any)["final"]; final != "ovpn" {
		t.Fatalf("restart-mode work final = %v, want ovpn", final)
	}
	for _, ob := range work["outbounds"].([]map[string]any) {
		if ob["tag"] == EgressSelectorTag {
			t.Fatal("restart mode must not emit the selector")
		}
		if ob["tag"] == "karing" {
			t.Fatal("restart mode must not emit out-of-profile clients")
		}
	}
	travel, err := Build(cfg, "travel", nil)
	if err != nil {
		t.Fatalf("Build(travel): %v", err)
	}
	if final := travel["route"].(map[string]any)["final"]; final != "karing" {
		t.Fatalf("restart-mode travel final = %v, want karing", final)
	}
}

func TestDesiredEgress(t *testing.T) {
	cfg := hotCfg()
	if got, err := DesiredEgress(cfg, "work"); err != nil || got != "ovpn" {
		t.Fatalf("DesiredEgress(work) = %q, %v; want ovpn", got, err)
	}
	if got, err := DesiredEgress(cfg, "travel"); err != nil || got != "karing" {
		t.Fatalf("DesiredEgress(travel) = %q, %v; want karing", got, err)
	}
	cfg.Routing.Default = "direct"
	if got, err := DesiredEgress(cfg, "travel"); err != nil || got != tagDirect {
		t.Fatalf("DesiredEgress with routing.default=direct = %q, %v; want direct", got, err)
	}
	if _, err := DesiredEgress(cfg, "nope"); err == nil {
		t.Fatal("DesiredEgress(unknown profile) must error")
	}
}

// StripHeader: renders made at different instants (and by different versions)
// must compare equal below the header; non-header bytes pass through.
func TestStripHeader(t *testing.T) {
	m := map[string]any{"log": map[string]any{"level": "error"}}
	restore := SetHeaderForTest("v1", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	a, err := Render(m)
	restore()
	if err != nil {
		t.Fatal(err)
	}
	restore = SetHeaderForTest("v2", time.Date(2027, 6, 7, 8, 9, 10, 0, time.UTC))
	b, err := Render(m)
	restore()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("sanity: raw renders with different headers should differ")
	}
	if !bytes.Equal(StripHeader(a), StripHeader(b)) {
		t.Fatalf("stripped renders differ:\n%s\n---\n%s", StripHeader(a), StripHeader(b))
	}
	plain := []byte("{\"not\": \"headered\"}")
	if !bytes.Equal(StripHeader(plain), plain) {
		t.Fatal("non-header input must pass through unchanged")
	}
}
