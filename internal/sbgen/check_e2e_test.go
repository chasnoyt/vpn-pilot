//go:build e2e_singbox

// Package sbgen E2E test: validates every committed golden against a real
// sing-box binary via `sing-box check -c <file>`. Catches generator drift when
// sing-box ships breaking schema changes (new required fields, renamed keys,
// stricter enum validation) — the kind of breakage that goldenCheck cannot see
// because it only compares our output to itself.
//
// Build tag keeps this opt-in: regular `go test ./...` stays fast and binary-free.
// Run with:
//
//	SINGBOX_BINARY=path/to/sing-box.exe go test -tags=e2e_singbox ./internal/sbgen/...
//
// or, when the bundled binary is in place under ./sing-box/sing-box.exe relative
// to the repo root, just `go test -tags=e2e_singbox ./internal/sbgen/...`.

package sbgen

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
)

func TestE2E_GoldensValidateAgainstSingBoxCheck(t *testing.T) {
	bin := resolveSingBoxBinary(t)
	goldens, err := filepath.Glob(filepath.Join("testdata", "*.golden.json"))
	if err != nil {
		t.Fatalf("glob testdata: %v", err)
	}
	if len(goldens) == 0 {
		t.Fatal("no golden files found in testdata/")
	}
	for _, golden := range goldens {
		t.Run(filepath.Base(golden), func(t *testing.T) {
			data, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("read %s: %v", golden, err)
			}
			runSingBoxCheck(t, bin, data, golden)
		})
	}
}

// runSingBoxCheck materialises the config (and the fail-closed rule-set file
// a block-mode config references — sing-box refuses to start when a local
// rule-set path is missing) in a temp dir and runs `sing-box check` with that
// dir as the working directory, mirroring how the watchdog and its sing-box
// child share a cwd at runtime.
func runSingBoxCheck(t *testing.T, bin string, rendered []byte, label string) {
	t.Helper()
	dir := t.TempDir()
	tmp := filepath.Join(dir, "config.json")
	if err := os.WriteFile(tmp, rendered, 0o644); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, FailClosedRuleSetFileName), FailClosedRuleSetDisarmed, 0o644); err != nil {
		t.Fatalf("write rule-set: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, FailClosedDNSRuleSetFileName), FailClosedDNSRuleSetDisarmed, 0o644); err != nil {
		t.Fatalf("write dns rule-set: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, DNSResolverRuleSetFileName), DynamicBypassRuleSetEmpty, 0o644); err != nil {
		t.Fatalf("write resolver rule-set: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ClientEndpointRuleSetFileName), DynamicBypassRuleSetEmpty, 0o644); err != nil {
		t.Fatalf("write endpoint rule-set: %v", err)
	}
	writeReferencedRuleSets(t, dir, rendered)
	cmd := exec.Command(bin, "check", "-c", tmp)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sing-box check rejected %s: %v\nbinary: %s\noutput:\n%s",
			label, err, bin, strings.TrimSpace(string(out)))
	}
}

// writeReferencedRuleSets materialises every local rule-set the config points
// at, by path, in addition to the four well-known names written above. A
// config generated for a real install references them relative to the
// sing-box working directory ("sing-box/pilot-dns-resolvers.rules.json"), and
// sing-box resolves those paths before it validates anything else — so a
// harness that only writes flat names fails on a path shape rather than on the
// schema it means to test.
func writeReferencedRuleSets(t *testing.T, dir string, rendered []byte) {
	t.Helper()
	for _, m := range ruleSetPathRe.FindAllSubmatch(rendered, -1) {
		rel := filepath.FromSlash(string(m[1]))
		if rel == "" || filepath.IsAbs(rel) {
			continue
		}
		full := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir for rule-set %s: %v", rel, err)
		}
		if _, err := os.Stat(full); err == nil {
			continue
		}
		if err := os.WriteFile(full, DynamicBypassRuleSetEmpty, 0o644); err != nil {
			t.Fatalf("write rule-set %s: %v", rel, err)
		}
	}
}

// ruleSetPathRe matches the "path" field of a local rule_set entry.
var ruleSetPathRe = regexp.MustCompile(`"path"\s*:\s*"([^"]+)"`)

// TestE2E_AdminBypassValidatesAgainstSingBoxCheck is the B99 (admin/SSH bypass)
// end-to-end guard. The unit test TestBuild_AdminBypassHostsExcludedFromTUN proves
// the generator merges admin_bypass_hosts into the tun inbound's
// route_exclude_address (with /32 normalization + dedup). This goes one level
// further: it renders the FULL effective config (keeping the real tun inbound,
// unlike the internal/e2e harness which swaps it for SOCKS) and feeds it to the
// REAL sing-box binary via `sing-box check`. That is the only layer that catches
// a B8-class sing-box version bump renaming/removing route_exclude_address or
// tightening tun-inbound validation — a break the byte-goldens and the map-level
// unit test cannot see. `sing-box check` is schema-only (it does not create the
// TUN device), so no admin and no driver are needed.
func TestE2E_AdminBypassValidatesAgainstSingBoxCheck(t *testing.T) {
	bin := resolveSingBoxBinary(t)

	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	cfg.SingBox.TUNRouteExcludeAddress = []string{"203.0.113.89/32"}
	cfg.SingBox.AdminBypassHosts = []string{
		"198.51.100.191",   // bare IPv4 -> /32 (real vps-a admin VPS shape)
		"198.51.100.94/32", // already CIDR
		"2001:db8::1",     // bare IPv6 -> /128
	}
	// Explicit DNS so the generator emits the legacy address-based server shape
	// instead of defaultDNSBlock()'s 1.12 typed shape, which the pinned 1.11.15
	// rejects (a real config always has a dns section; an empty one is its own
	// latent bug, tracked separately). This test is about route_exclude_address,
	// not DNS.
	cfg.DNS = config.DNS{
		Servers: []config.DNSServer{
			{Tag: "public", Address: "https://1.1.1.1/dns-query", Detour: "via:karing"},
		},
	}

	rendered, err := RenderEffective(cfg, "p", nil)
	if err != nil {
		t.Fatalf("RenderEffective: %v", err)
	}

	// The normalized admin IPs must be present in the exact bytes sing-box
	// validates (substring, not json.Unmarshal: RenderEffective prepends a JSONC
	// header comment that the stdlib JSON parser would reject).
	for _, want := range []string{
		`"203.0.113.89/32"`, `"198.51.100.191/32"`, `"198.51.100.94/32"`, `"2001:db8::1/128"`,
	} {
		if !strings.Contains(string(rendered), want) {
			t.Errorf("rendered effective config missing route_exclude entry %s", want)
		}
	}

	// The real sing-box binary must accept the tun inbound + route_exclude_address.
	runSingBoxCheck(t, bin, rendered, "admin-bypass config")
}

// TestE2E_HotSwitchSelectorValidatesAgainstSingBoxCheck is the hot
// profile-switch gate (singbox.profile_switch: hot): the pinned sing-box
// must accept the union render with the pilot-egress selector — type
// `selector`, explicit `default`, `interrupt_exist_connections` — wired as
// route.final. Runs `sing-box check` for every profile's render, which are
// byte-identical below the header by construction (unit-tested in
// hot_switch_test.go); this layer only exists to catch a B8-class sing-box
// bump changing selector semantics.
func TestE2E_HotSwitchSelectorValidatesAgainstSingBoxCheck(t *testing.T) {
	bin := resolveSingBoxBinary(t)

	cfg := hotCfg()
	// Legacy 1.11 DNS shape, same reasoning as the admin-bypass test above.
	cfg.DNS = config.DNS{
		Servers: []config.DNSServer{
			{Tag: "public", Address: "https://1.1.1.1/dns-query"},
		},
	}

	for _, profile := range []string{"work", "travel"} {
		rendered, err := RenderEffective(cfg, profile, nil)
		if err != nil {
			t.Fatalf("RenderEffective(%s): %v", profile, err)
		}
		if !strings.Contains(string(rendered), `"`+EgressSelectorTag+`"`) {
			t.Fatalf("render for %s misses the %s selector", profile, EgressSelectorTag)
		}
		runSingBoxCheck(t, bin, rendered, "hot-switch config for profile "+profile)
	}
}

// TestE2E_FailClosedSelectorValidatesAgainstSingBoxCheck is the
// routing.on_client_down: block gate. The unit tests prove the generator wraps
// every client reference in a `pilot-via-<client>` selector over
// [<client>, block]; only the real binary can prove the pinned sing-box
// accepts that shape — a selector whose member is the legacy special `block`
// outbound, referenced from route.final, an ordered rule and a DNS detour at
// once. If a version bump ever removes the legacy block outbound (see
// .claude/rules/singbox-routing.md — 1.13 already did), this is where it
// surfaces, not on the user's machine with traffic cut.
func TestE2E_FailClosedSelectorValidatesAgainstSingBoxCheck(t *testing.T) {
	bin := resolveSingBoxBinary(t)

	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": proxyClient(3067),
		"ovpn":   tunnelClient("OpenVPN TAP-Windows6"),
	}, "p", []string{"karing", "ovpn"})
	cfg.Routing = config.Routing{
		Default:      "via:karing",
		OnClientDown: config.OnClientDownBlock,
		Rules: []config.RouteRule{
			{Match: config.RouteMatch{DomainSuffix: []string{".corp.example"}}, Outbound: "via:ovpn"},
		},
	}
	// Legacy 1.11 DNS shape, same reasoning as the admin-bypass test above.
	cfg.DNS = config.DNS{
		Servers: []config.DNSServer{
			{Tag: "public", Address: "https://1.1.1.1/dns-query", Detour: "via:karing"},
		},
	}

	rendered, err := RenderEffective(cfg, "p", nil)
	if err != nil {
		t.Fatalf("RenderEffective: %v", err)
	}
	for _, want := range []string{`"` + FailClosedSelectorTag("karing") + `"`, `"` + FailClosedSelectorTag("ovpn") + `"`} {
		if !strings.Contains(string(rendered), want) {
			t.Errorf("rendered effective config misses fail-closed selector %s", want)
		}
	}

	// Block mode now also emits the terminal {rule_set, action: reject} rule
	// plus the local rule-set reference — the pinned binary must accept both
	// the disarmed and the armed rule-set bodies.
	if !strings.Contains(string(rendered), `"`+FailClosedRuleSetTag+`"`) {
		t.Errorf("rendered fail-closed config misses the %s rule-set", FailClosedRuleSetTag)
	}
	runSingBoxCheck(t, bin, rendered, "fail-closed config (disarmed rule-set)")

	dir := t.TempDir()
	tmp := filepath.Join(dir, "config.json")
	if err := os.WriteFile(tmp, rendered, 0o644); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, FailClosedRuleSetFileName), FailClosedRuleSetArmed, 0o644); err != nil {
		t.Fatalf("write armed rule-set: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, FailClosedDNSRuleSetFileName), FailClosedDNSRuleSetArmed, 0o644); err != nil {
		t.Fatalf("write armed dns rule-set: %v", err)
	}
	// The dynamic bypass files get POPULATED bodies here — the shape the
	// supervisor's maintainers write at runtime must be one the real binary
	// accepts (dynbypass.RenderBody output; literal to avoid an import cycle).
	populated := []byte("{\n  \"version\": 1,\n  \"rules\": [\n    {\n      \"ip_cidr\": [\n        \"192.168.1.1/32\",\n        \"198.51.100.70/32\"\n      ]\n    }\n  ]\n}\n")
	if err := os.WriteFile(filepath.Join(dir, DNSResolverRuleSetFileName), populated, 0o644); err != nil {
		t.Fatalf("write populated resolver rule-set: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ClientEndpointRuleSetFileName), populated, 0o644); err != nil {
		t.Fatalf("write populated endpoint rule-set: %v", err)
	}
	cmd := exec.Command(bin, "check", "-c", tmp)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sing-box check rejected the fail-closed config with the ARMED rule-sets: %v\nbinary: %s\noutput:\n%s",
			err, bin, strings.TrimSpace(string(out)))
	}
}

// TestE2E_FailClosedDNSFallbackValidatesAgainstSingBoxCheck is the on_down.dns
// gate: the head dns rule {rule_set, server, disable_cache, rewrite_ttl} rides
// the legacy action-less rule shape, where the two cache options are route
// action fields — the pinned binary must accept it with the per-client
// fallback rule-set both disarmed and armed. No golden carries this rule.
func TestE2E_FailClosedDNSFallbackValidatesAgainstSingBoxCheck(t *testing.T) {
	bin := resolveSingBoxBinary(t)

	cfg := fallbackCfg()
	rendered, err := RenderEffective(cfg, "p", nil)
	if err != nil {
		t.Fatalf("RenderEffective: %v", err)
	}
	for _, want := range []string{`"` + FailClosedDNSFallbackRuleSetTag("ovpn") + `"`, `"disable_cache"`, `"rewrite_ttl"`} {
		if !strings.Contains(string(rendered), want) {
			t.Errorf("rendered fallback config misses %s", want)
		}
	}
	runSingBoxCheck(t, bin, rendered, "fallback config (disarmed rule-set)")

	dir := t.TempDir()
	tmp := filepath.Join(dir, "config.json")
	if err := os.WriteFile(tmp, rendered, 0o644); err != nil {
		t.Fatalf("write tmp: %v", err)
	}
	writeReferencedRuleSets(t, dir, rendered)
	armed := filepath.Join(dir, filepath.FromSlash(FailClosedDNSFallbackRuleSetPath(cfg, "ovpn")))
	if err := os.WriteFile(armed, FailClosedDNSFallbackRuleSetArmed(cfg, "ovpn"), 0o644); err != nil {
		t.Fatalf("write armed fallback rule-set: %v", err)
	}
	cmd := exec.Command(bin, "check", "-c", tmp)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("sing-box check rejected the fallback config with the ARMED rule-set: %v\nbinary: %s\noutput:\n%s",
			err, bin, strings.TrimSpace(string(out)))
	}
}

// resolveSingBoxBinary picks the sing-box.exe path in this priority:
//  1. SINGBOX_BINARY env var (explicit caller override, e.g. CI),
//  2. ../../sing-box/sing-box.exe relative to the test working directory
//     (the repo's bundled location populated by scripts/fetch-singbox.ps1).
//
// If neither resolves to an existing file the test is skipped — this lets
// the build tag be present in CI even when the binary hasn't been fetched yet.
func resolveSingBoxBinary(t *testing.T) string {
	t.Helper()
	candidates := []string{}
	if env := strings.TrimSpace(os.Getenv("SINGBOX_BINARY")); env != "" {
		candidates = append(candidates, env)
	}
	candidates = append(candidates, filepath.Join("..", "..", "sing-box", "sing-box.exe"))
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			abs, err := filepath.Abs(c)
			if err == nil {
				return abs
			}
			return c
		}
	}
	t.Skipf("sing-box binary not found (set SINGBOX_BINARY or run scripts/fetch-singbox.ps1); checked: %v", candidates)
	return ""
}
