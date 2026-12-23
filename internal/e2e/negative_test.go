//go:build e2e_route_policy && windows

// Layer-3 vpn-pilot E2E: failure-mode regression for sing-box routing.
//
// Where Layers 1 and 2 verify "the right outbound was chosen and bytes
// flowed", Layer 3 asks the dual question: "when the chosen path is
// broken, does the request actually fail rather than silently fall
// through to a working but wrong path?" Silent fallthrough is a serious
// regression class — it turns a configuration intent into a security
// hole (e.g., `outbound: block` quietly routing direct).
//
// Hermetic, same harness as Layer 1, same build tag — runs as part of
// `task test:e2e:policy`. Cases:
//
//  1. block_outbound — `outbound: block` rule. sing-box must refuse the
//     CONNECT, never expose a usable conn.
//  2. dead_proxy_upstream — proxy outbound pointing at a port with
//     nothing listening. sing-box's upstream dial must fail; the
//     inbound conn must not yield bytes.
//  3. nonexistent_bind_interface — tunnel outbound bound to a Windows
//     adapter name that doesn't exist. sing-box's interface-bound dial
//     must fail.
//
// Expected user-observable behaviour: either DialThroughSOCKS itself
// errors (non-zero SOCKS REP code), or the conn opens but the first
// read returns EOF / zero bytes. Either is a pass; success-with-data
// from a broken upstream is a fail.

package e2e_test

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/e2e/harness"
	"singbox-watchdog/internal/sbgen"
)

func TestE2E_Negative_RoutingFailuresHandled(t *testing.T) {
	bin := harness.ResolveSingBoxBinary(t)

	socksInPort := harness.MustFreePort(t)
	clashPort := harness.MustFreePort(t)
	// deadPort: allocated by MustFreePort then immediately released, so
	// nothing is listening on it. Tiny TOCTOU window — if a process binds
	// the port before sing-box dials, the test mis-describes its assertion.
	// Localhost-only with a random ephemeral port makes that essentially
	// never happen on a developer machine.
	deadPort := harness.MustFreePort(t)

	workDir := t.TempDir()
	yamlBody := buildNegativeYAML(socksInPort, clashPort, deadPort)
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

	inboundAddr := fmt.Sprintf("127.0.0.1:%d", socksInPort)
	if err := harness.WaitForListen(inboundAddr, 5*time.Second); err != nil {
		t.Fatalf("sing-box socks inbound never bound: %v", err)
	}

	cases := []struct {
		name string
		host string
		port uint16
	}{
		{"block_outbound_refuses_connect", "host.blocked.test", 80},
		{"dead_proxy_upstream_yields_no_bytes", "host.dead.test", 80},
		{"nonexistent_bind_interface_yields_no_bytes", "host.badtun.test", 80},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			conn, err := harness.DialThroughSOCKS(inboundAddr, c.host, c.port, 5*time.Second)
			expectBrokenUpstream(t, c.host, c.port, conn, err)
		})
	}
}

// expectBrokenUpstream asserts that the SOCKS dial outcome is consistent
// with a broken upstream. Two acceptable shapes:
//
//   - SOCKS handshake itself errored (sing-box returned non-zero REP). The
//     wrapper in DialThroughSOCKS surfaces this as "REP=0x.." substring.
//   - SOCKS handshake succeeded (REP=0x00), but the upstream is dead, so
//     the first read returns EOF with no bytes.
//
// A success+data outcome means the request reached *something* — that's
// either a routing fall-through (a regression) or the upstream is
// unexpectedly alive.
func expectBrokenUpstream(t *testing.T, host string, port uint16, conn net.Conn, dialErr error) {
	t.Helper()
	if dialErr != nil {
		t.Logf("[ok] dial to %s:%d failed at SOCKS layer: %v", host, port, dialErr)
		return
	}
	if conn == nil {
		t.Fatalf("DialThroughSOCKS returned nil error AND nil conn for %s:%d", host, port)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	switch {
	case errors.Is(err, io.EOF):
		t.Logf("[ok] dial to %s:%d completed SOCKS handshake but upstream is dead (EOF before any bytes)", host, port)
	case err != nil:
		t.Logf("[ok] dial to %s:%d completed SOCKS handshake but read errored: %v", host, port, err)
	case n == 0:
		t.Logf("[ok] dial to %s:%d completed SOCKS handshake but read returned 0 bytes", host, port)
	default:
		t.Errorf("dial to %s:%d unexpectedly yielded %d bytes from a broken upstream: %q. "+
			"Either the routing rule fell through to a working outbound (regression), "+
			"or something is squatting on the dead-port we picked (rerun the test).",
			host, port, n, strings.TrimSpace(string(buf[:n])))
	}
}

// buildNegativeYAML composes a fixture that wires three failure-mode
// outbounds and points routing rules at them by domain. The fixture
// shares the SOCKS-inbound + /dns-removed shape with policy_test.go so
// the test stays hermetic and doesn't depend on the bundled sing-box
// version's DNS schema.
//
// Note: cfg.Load does NOT verify that the adapter name in fake-bad-tunnel
// exists on the system — adapter-existence is a runtime concern surfaced
// by doctor and the activator, not by config validation. That's exactly
// why we can construct this fixture: sbgen happily emits an outbound
// with `bind_interface: <missing>`, and sing-box's dial-time error is
// what we want to observe.
func buildNegativeYAML(socksInPort, clashPort, deadPort int) string {
	return fmt.Sprintf(`
singbox:
  config_mode: auto
  tun_interface: e2e-negative-tun-unused
  effective_path: ./e2e-negative.effective.json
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
      - op: remove
        path: "/dns"

clash_api:
  enabled: true
  url: "http://127.0.0.1:%d"

clients:
  fake-dead-karing:
    run_by: user
    type: proxy
    kind: generic
    port: %d
    wait_for_up: 5s
  fake-bad-tunnel:
    run_by: user
    type: tunnel
    kind: generic
    adapter: "vpn-pilot Layer3 Adapter Does Not Exist"
    wait_for_up: 5s

profiles:
  test: [fake-dead-karing, fake-bad-tunnel]

default_profile: test

routing:
  default: direct
  rules:
    - match: { domain_suffix: ["blocked.test"] }
      outbound: block
    - match: { domain_suffix: ["dead.test"] }
      outbound: via:fake-dead-karing
    - match: { domain_suffix: ["badtun.test"] }
      outbound: via:fake-bad-tunnel
`, socksInPort, clashPort, deadPort)
}
