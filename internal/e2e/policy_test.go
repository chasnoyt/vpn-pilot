//go:build e2e_route_policy && windows

// Layer-1 vpn-pilot E2E: route-policy attribution with fake outbounds.
//
// Goal: prove that the user's `routing.rules[]` translates through sbgen and
// sing-box into the correct outbound selection, without spinning up real
// VPN clients. Each `type: proxy` client in the fixture is replaced by a
// fake SOCKS5 server running in-process; sing-box dials the fake exactly as
// it would a real Karing/v2rayN/Hiddify SOCKS endpoint. The fake writes a
// TAG=<name> magic line back to the test client, providing a primary
// attribution signal. A secondary signal comes from sing-box's clash-api
// /connections endpoint, which records the outbound tag chosen per
// connection.
//
// Hermetic: no admin, no TUN, no real network. Only requirement is a
// sing-box.exe at ./sing-box/sing-box.exe (or SINGBOX_BINARY env).
//
// Run with:
//
//	go test -tags=e2e_route_policy -timeout 60s -count=1 ./internal/e2e/...
//
// Or via task: `task test:e2e:policy`.
package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/e2e/harness"
	"singbox-watchdog/internal/probe"
	"singbox-watchdog/internal/sbgen"
)

func TestE2E_RoutePolicy_RouteRulesPickCorrectOutbound(t *testing.T) {
	bin := harness.ResolveSingBoxBinary(t)

	karingPort := harness.MustFreePort(t)
	ovpnPort := harness.MustFreePort(t)
	directPort := harness.MustFreePort(t)
	socksInPort := harness.MustFreePort(t)
	clashPort := harness.MustFreePort(t)

	// Fake stand-ins for the two `type: proxy` clients in the fixture.
	// HoldOpen=2s gives clash-api a window to record the conn before it is
	// reaped from the in-memory buffer.
	_ = harness.StartFakeSOCKS(t, "fake-karing", karingPort, 2*time.Second)
	_ = harness.StartFakeSOCKS(t, "fake-openvpn", ovpnPort, 2*time.Second)
	// Tag listener for the literal `direct` outbound — there is no SOCKS
	// hop on direct, so the only place to inject a tag is the destination.
	_ = harness.StartTagListener(t, "direct-target", directPort, 2*time.Second)

	workDir := t.TempDir()
	yamlBody := buildE2EYAML(socksInPort, clashPort, karingPort, ovpnPort)
	yamlPath := filepath.Join(workDir, "config.yaml")
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}

	cfg, warnings, err := config.Load(yamlPath)
	if err != nil {
		t.Fatalf("config.Load: %v\nyaml:\n%s", err, yamlBody)
	}
	for _, w := range warnings {
		t.Logf("config warning: %s", w)
	}

	// Run the production sbgen pipeline (Build → applyOverrides → Render →
	// atomic write). A regression in any of those stages fails this gate.
	jsonPath := filepath.Join(workDir, "config.json")
	cfg.SingBox.EffectivePath = jsonPath // the rule-set files are written next to it
	if err := sbgen.Write(cfg, cfg.DefaultProfile, nil, jsonPath); err != nil {
		t.Fatalf("sbgen.Write: %v", err)
	}
	if testing.Verbose() {
		if data, err := os.ReadFile(jsonPath); err == nil {
			t.Logf("rendered sing-box config:\n%s", data)
		}
	}

	_ = harness.StartSingBox(t, bin, jsonPath)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	clashClient := probe.NewClashClient(cfg)
	if clashClient == nil {
		t.Fatal("probe.NewClashClient returned nil — clash_api should be enabled in fixture")
	}
	if err := harness.WaitForClashAPI(ctx, clashClient, 15*time.Second); err != nil {
		t.Fatalf("clash-api never came up: %v", err)
	}

	inboundAddr := fmt.Sprintf("127.0.0.1:%d", socksInPort)
	if err := harness.WaitForListen(inboundAddr, 5*time.Second); err != nil {
		t.Fatalf("sing-box socks inbound never bound: %v", err)
	}

	type routingCase struct {
		name             string
		host             string
		port             uint16
		expectedTag      string // "TAG=<expectedTag>\n" magic line
		expectedOutbound string // sing-box outbound tag in clash chains[0]
	}
	cases := []routingCase{
		{
			name:             "domain_suffix_routes_via_fake_karing",
			host:             "host.karing.test",
			port:             80,
			expectedTag:      "fake-karing",
			expectedOutbound: "fake-karing",
		},
		{
			name:             "domain_suffix_routes_via_fake_openvpn",
			host:             "alpha.openvpn.test",
			port:             443,
			expectedTag:      "fake-openvpn",
			expectedOutbound: "fake-openvpn",
		},
		{
			name:             "ip_cidr_routes_direct",
			host:             "127.0.0.1",
			port:             uint16(directPort),
			expectedTag:      "direct-target",
			expectedOutbound: "direct",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn, err := harness.DialThroughSOCKS(inboundAddr, c.host, c.port, 5*time.Second)
			if err != nil {
				t.Fatalf("DialThroughSOCKS to %s:%d: %v", c.host, c.port, err)
			}
			defer conn.Close()

			_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
			buf := make([]byte, 64)
			n, err := conn.Read(buf)
			if err != nil && !errors.Is(err, io.EOF) {
				t.Fatalf("read magic line: %v", err)
			}
			got := strings.TrimRight(string(buf[:n]), "\r\n")
			want := "TAG=" + c.expectedTag
			if got != want {
				t.Errorf("magic line: got %q, want %q (n=%d)", got, want, n)
			}

			verifyOutboundViaClashAPI(t, ctx, clashClient, c.host, c.port, c.expectedOutbound)
		})
	}
}

// verifyOutboundViaClashAPI cross-checks the magic-line attribution against
// sing-box's own routing decision as reported via clash-api /connections.
// Two independent signals agreeing is overdetermined evidence; either one
// failing on its own would be ambiguous.
func verifyOutboundViaClashAPI(t *testing.T, ctx context.Context, client *probe.ClashClient, host string, port uint16, wantOutbound string) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var lastErr string
	for time.Now().Before(deadline) {
		snap := client.Snapshot(ctx)
		if snap.Err != "" {
			lastErr = snap.Err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		for _, c := range snap.Connections {
			if !matchClashConn(c, host, port) {
				continue
			}
			got := c.Outbound()
			if strings.EqualFold(got, wantOutbound) {
				return
			}
			t.Errorf("clash-api: conn to %s:%d picked outbound %q, want %q (rule=%s payload=%s)",
				host, port, got, wantOutbound, c.Rule, c.RulePayload)
			return
		}
		lastErr = fmt.Sprintf("no clash-api conn record found for %s:%d (saw %d conns)",
			host, port, len(snap.Connections))
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr == "" {
		lastErr = "no error reported"
	}
	t.Errorf("clash-api never recorded conn to %s:%d: %s", host, port, lastErr)
}

func matchClashConn(c probe.ClashConn, host string, port uint16) bool {
	if c.DstPort != fmt.Sprint(port) {
		return false
	}
	if c.Host == host {
		return true
	}
	if c.DstIP == host {
		return true
	}
	return false
}

// buildE2EYAML produces the test fixture inline so port allocations can flow
// in from the test runtime. The shape mirrors a minimal production
// auto-mode config: two proxy-type clients, one routing profile, three
// rules covering domain/IP/default-bypass, plus an override patch that
// swaps the generator's TUN inbound for a localhost SOCKS inbound (no
// admin, no TUN driver). The generator wires fake-karing and fake-openvpn
// to 127.0.0.1:<port> SOCKS outbounds via the standard `type: proxy`
// path, so the routing rules see real outbound selection — only the
// upstream daemons are simulated.
func buildE2EYAML(socksInPort, clashPort, karingPort, ovpnPort int) string {
	return fmt.Sprintf(`
singbox:
  config_mode: auto
  tun_interface: e2e-test-tun-unused
  effective_path: ./e2e.effective.json
  cleanup: "off"
  log_level: warn
  packet_log_policy: drop
  dns_log_policy: drop
  overrides:
    patches:
      - op: replace
        path: "/inbounds/0"
        value:
          type: socks
          tag: e2e-in
          listen: "127.0.0.1"
          listen_port: %d
          sniff: false
      # sbgen.defaultDNSBlock emits the typed sing-box 1.12+ DNS server
      # shape ({type: local}). The bundled binary at ./sing-box may be older
      # (1.11.x) and rejects unknown field "type". The Layer-1 test does not
      # trigger any DNS lookups (domain_suffix matches pre-resolution; IP
      # rules use literal IPs), so dropping /dns lets sing-box fall back to
      # its built-in default and keeps the test agnostic to the bundled
      # binary version.
      - op: remove
        path: "/dns"

clash_api:
  enabled: true
  url: "http://127.0.0.1:%d"

clients:
  fake-karing:
    run_by: user
    type: proxy
    kind: generic
    port: %d
    wait_for_up: 5s
  fake-openvpn:
    run_by: user
    type: proxy
    kind: generic
    port: %d
    wait_for_up: 5s

profiles:
  test: [fake-karing, fake-openvpn]

default_profile: test

routing:
  default: direct
  rules:
    - match: { domain_suffix: ["karing.test"] }
      outbound: via:fake-karing
    - match: { domain_suffix: ["openvpn.test"] }
      outbound: via:fake-openvpn
    - match: { ip_cidr: ["127.0.0.0/8"] }
      outbound: direct
`, socksInPort, clashPort, karingPort, ovpnPort)
}

// TestE2E_RoutePolicy_AutoProcessBypassEmittedInRenderedJSON closes the
// loop on the Cross-VPN trampoline invariant: it generates a fixture
// with kind-aware clients (kind: karing + kind: openvpn), runs the full
// sbgen pipeline (Build → applyOverrides → Render → write), reads the
// rendered file as JSON, and verifies the auto-bypass rule (the learned
// client endpoints rule-set, never process_name) is present AND positioned
// after the user's destination rule. A unit test on the
// in-memory map (TestBuild_AutoProcessBypass_*) covers the generator;
// this test guards the rendering+marshalling path that turns it into
// the bytes sing-box reads at startup.
func TestE2E_RoutePolicy_AutoProcessBypassEmittedInRenderedJSON(t *testing.T) {
	workDir := t.TempDir()
	yamlPath := filepath.Join(workDir, "config.yaml")
	yamlBody := buildKindAwareYAML()
	if err := os.WriteFile(yamlPath, []byte(yamlBody), 0o644); err != nil {
		t.Fatalf("write yaml: %v", err)
	}
	cfg, _, err := config.Load(yamlPath)
	if err != nil {
		t.Fatalf("config.Load: %v\nyaml:\n%s", err, yamlBody)
	}
	jsonPath := filepath.Join(workDir, "config.json")
	cfg.SingBox.EffectivePath = jsonPath // the rule-set files are written next to it
	if err := sbgen.Write(cfg, cfg.DefaultProfile, nil, jsonPath); err != nil {
		t.Fatalf("sbgen.Write: %v", err)
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatalf("read rendered json: %v", err)
	}
	// sbgen prepends a "// generated by ..." JSONC header. json.Unmarshal
	// accepts JSONC only when the comments are a single leading line; we
	// strip it here for robustness.
	body := raw
	if i := strings.Index(string(body), "{"); i > 0 {
		body = body[i:]
	}
	var rendered struct {
		Route struct {
			Rules []map[string]any `json:"rules"`
		} `json:"route"`
	}
	if err := json.Unmarshal(body, &rendered); err != nil {
		t.Fatalf("unmarshal rendered: %v\nfirst 400 bytes:\n%s", err, string(raw[:min(400, len(raw))]))
	}

	domainIdx, autoIdx := -1, -1
	for i, r := range rendered.Route.Rules {
		if ds, ok := r["domain_suffix"].([]any); ok && len(ds) > 0 && ds[0] == "corp-y.example" {
			domainIdx = i
		}
		if rs, ok := r["rule_set"].([]any); ok && len(rs) == 1 && rs[0] == sbgen.ClientEndpointRuleSetTag && r["outbound"] == "direct" {
			autoIdx = i
		}
		if _, ok := r["process_name"]; ok {
			t.Errorf("route.rules[%d] carries process_name: %#v", i, r)
		}
	}
	if domainIdx < 0 {
		t.Fatalf("rendered route.rules missing domain_suffix=corp-y.example entry: %#v", rendered.Route.Rules)
	}
	if autoIdx < 0 {
		t.Fatalf("rendered route.rules missing the %s auto-bypass: %#v", sbgen.ClientEndpointRuleSetTag, rendered.Route.Rules)
	}
	if _, err := os.Stat(filepath.Join(workDir, sbgen.ClientEndpointRuleSetFileName)); err != nil {
		t.Errorf("the rule-set file sing-box loads at startup is missing: %v", err)
	}
	if domainIdx >= autoIdx {
		t.Errorf("rendered ordering violates Cross-VPN trampoline: domain rule at %d must precede auto-bypass at %d", domainIdx, autoIdx)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// buildKindAwareYAML produces a fixture with real `kind` values so sbgen's
// auto-process-bypass kicks in. Distinct from buildE2EYAML which uses
// kind: generic for fakes and therefore never triggers the auto-emit.
func buildKindAwareYAML() string {
	return `
singbox:
  config_mode: auto
  tun_interface: e2e-kindaware-tun-unused
  effective_path: ./e2e-kindaware.effective.json
  cleanup: "off"
  log_level: warn
  packet_log_policy: drop
  dns_log_policy: drop

clash_api:
  enabled: false

clients:
  karing:
    run_by: user
    type: proxy
    kind: karing
    color: brightblue
    port: 3067
    wait_for_up: 5s
  openvpn-corp:
    run_by: user
    type: tunnel
    kind: openvpn
    color: yellow
    adapter: "OpenVPN TAP-Windows6"
    wait_for_up: 5s

profiles:
  test: [karing, openvpn-corp]

default_profile: test

routing:
  default: via:karing
  rules:
    - match: { domain_suffix: ["corp-y.example"] }
      outbound: via:openvpn-corp
`
}
