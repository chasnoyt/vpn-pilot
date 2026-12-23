//go:build e2e_route_policy && windows

// B111 E2E: the watchdog-native egress bridge carries real traffic through a
// REAL sing-box HTTP inbound.
//
// The unit tests in internal/egressbridge prove the bridge's protocol against a
// mock HTTP-CONNECT upstream. This test closes the integration gap: it spawns
// the bundled sing-box with an http inbound (the bridge's upstream) and a
// direct outbound, runs the real egressbridge.Run on top, and drives a CONNECT
// through the bridge to a local echo target. A successful round-trip proves the
// full chain client -> bridge -> sing-box http inbound -> direct -> target.
//
// Hermetic (loopback only, no internet), same harness + build tag as the other
// Layer-1/3 policy E2Es. Runs via `task test:e2e:policy`. Skips when the
// sing-box binary is absent.

package e2e_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/e2e/harness"
	"singbox-watchdog/internal/egressbridge"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/sbgen"
)

func TestE2E_EgressBridge_TunnelsThroughRealSingBox(t *testing.T) {
	bin := harness.ResolveSingBoxBinary(t)

	httpInPort := harness.MustFreePort(t) // sing-box http inbound = the bridge's upstream
	clashPort := harness.MustFreePort(t)
	noopPort := harness.MustFreePort(t) // unused proxy-client port (default route is direct)

	workDir := t.TempDir()
	yamlBody := buildBridgeYAML(httpInPort, clashPort, noopPort)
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
	httpInAddr := fmt.Sprintf("127.0.0.1:%d", httpInPort)
	if err := harness.WaitForListen(httpInAddr, 8*time.Second); err != nil {
		t.Fatalf("sing-box http inbound never bound: %v", err)
	}

	// Local echo target the bridge will reach via sing-box's direct outbound.
	targetAddr := startEchoTarget(t)

	// The bridge itself, pointed at the real sing-box http inbound.
	bridgeAddr := fmt.Sprintf("127.0.0.1:%d", harness.MustFreePort(t))
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = egressbridge.Run(ctx, egressbridge.Options{
			Listen:      bridgeAddr,
			Upstream:    httpInAddr,
			HoldTimeout: 5 * time.Second,
		}, zerolog.Nop(), events.NewBus())
	}()
	if err := harness.WaitForListen(bridgeAddr, 5*time.Second); err != nil {
		t.Fatalf("egress bridge never bound: %v", err)
	}

	// CONNECT through the bridge to the echo target and verify a round-trip.
	c, err := net.DialTimeout("tcp", bridgeAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial bridge: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targetAddr, targetAddr)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200 (chain client->bridge->sing-box->direct->target)", resp.StatusCode)
	}
	const payload = "e2e-ping"
	if _, err := c.Write([]byte(payload)); err != nil {
		t.Fatalf("write through tunnel: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatalf("read echo through tunnel: %v", err)
	}
	if string(got) != payload {
		t.Fatalf("echo = %q, want %q", got, payload)
	}
	t.Logf("[ok] %s tunnelled bridge(%s) -> sing-box http(%s) -> direct -> target(%s)",
		payload, bridgeAddr, httpInAddr, targetAddr)
}

// startEchoTarget runs a loopback TCP echo server and returns its host:port.
func startEchoTarget(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo target listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				io.Copy(conn, conn)
				conn.Close()
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// buildBridgeYAML wires sing-box with an http inbound (the bridge's upstream)
// and a direct default route, sharing the SOCKS/policy fixture shape (patched
// inbounds[0], /dns removed) so it stays hermetic across sing-box DNS schemas.
func buildBridgeYAML(httpInPort, clashPort, noopPort int) string {
	return fmt.Sprintf(`
singbox:
  config_mode: auto
  tun_interface: e2e-bridge-tun-unused
  effective_path: ./e2e-bridge.effective.json
  cleanup: "off"
  log_level: warn
  packet_log_policy: drop
  dns_log_policy: drop
  overrides:
    patches:
      - op: replace
        path: "/inbounds/0"
        value:
          type: http
          tag: e2e-http-in
          listen: "127.0.0.1"
          listen_port: %d
      - op: remove
        path: "/dns"

clash_api:
  enabled: true
  url: "http://127.0.0.1:%d"

clients:
  noop:
    run_by: user
    type: proxy
    kind: generic
    port: %d
    wait_for_up: 5s

profiles:
  test: [noop]

default_profile: test

routing:
  default: direct
`, httpInPort, clashPort, noopPort)
}
