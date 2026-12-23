//go:build e2e_full && windows

// Layer-2 vpn-pilot E2E: route-policy attribution against REAL Karing and
// OpenVPN underlays.
//
// Where Layer 1 substituted fake SOCKS servers for proxy clients, Layer 2
// requires the user's real Karing.exe to be running (GUI tray) and, for
// OpenVPN cases, the user's real OpenVPN tunnel adapter to be Up. The test
// generates a fixture pointing at those exact ports/adapters, runs sbgen,
// spawns its own sing-box on a SOCKS inbound (no TUN — avoids fighting
// Karing's own TUN for default-route ownership), then drives requests
// through sing-box's outbound chain and verifies attribution by:
//
//  1. egress IP read from a reflector endpoint (api.ipify.org by default),
//     compared to env-supplied KARING_EGRESS_CIDR;
//  2. clash-api /connections chains[0] outbound tag.
//
// Two independent signals agreeing is overdetermined evidence the request
// flowed through the intended underlay. Either signal alone is ambiguous.
//
// Skip semantics: the test is a *regression harness*, not a CI gate. It
// skips with actionable hints when env is missing, Karing isn't running,
// or OpenVPN isn't connected. Only routing regressions cause failures.
//
// Run:
//
//	task test:e2e:full
//	# or directly:
//	go test -tags=e2e_full -timeout 180s -count=1 ./internal/e2e/...

package e2e_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/e2e/harness"
	"singbox-watchdog/internal/probe"
	"singbox-watchdog/internal/sbgen"
)

func TestE2E_RealUnderlay_RoutingThroughLiveClients(t *testing.T) {
	bin := harness.ResolveSingBoxBinary(t)
	env := harness.LoadFullEnv(t)

	// Hard requirement: Karing must be running. Skip otherwise.
	harness.RequireKaringSurface(t, env.KaringPort)

	// Soft requirement: OpenVPN may or may not be up — drives whether the
	// openvpn cases run.
	ovpnIP, ovpnUp := harness.MaybeOpenVPNSurface(t, env.OpenVPNAdapter)
	if ovpnUp {
		t.Logf("OpenVPN adapter %q is Up with IPv4 %s — OpenVPN cases enabled", env.OpenVPNAdapter, ovpnIP)
	}

	// Allocate test-only ports so we never collide with the user's
	// production sing-box (which may be running with default 9090 clash
	// and a TUN inbound).
	socksInPort := harness.MustFreePort(t)
	clashPort := harness.MustFreePort(t)
	directPort := harness.MustFreePort(t)
	_ = harness.StartTagListener(t, "direct-target", directPort, 2*time.Second)

	workDir := t.TempDir()
	yamlBody := buildFullYAML(socksInPort, clashPort, env, ovpnUp)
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

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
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

	t.Run("karing_routes_egress_via_real_proxy", func(t *testing.T) {
		runKaringEgressCase(t, ctx, clashClient, inboundAddr, env)
	})

	t.Run("ip_cidr_routes_direct", func(t *testing.T) {
		runDirectCase(t, ctx, clashClient, inboundAddr, directPort)
	})

	if ovpnUp {
		t.Run("openvpn_routes_via_real_tunnel", func(t *testing.T) {
			runOpenVPNCase(t, ctx, clashClient, inboundAddr, env)
		})
	} else {
		t.Run("openvpn_skipped_no_adapter", func(t *testing.T) {
			t.Skip("OpenVPN adapter is not Up (see earlier log lines for the exact reason)")
		})
	}
}

// runKaringEgressCase drives a request that the fixture's routing rules
// must steer to via:karing. Verifies (a) the response body is an IP that
// falls in env.KaringEgressCIDR (when configured) and (b) clash-api
// reports outbound=karing for the conn. Fails on either mismatch.
func runKaringEgressCase(t *testing.T, ctx context.Context, clashClient *probe.ClashClient, inboundAddr string, env harness.FullEnv) {
	t.Helper()
	host, port, err := splitHostPortDefault(env.EgressReflectorURL, 443)
	if err != nil {
		t.Fatalf("parse EGRESS_REFLECTOR_URL: %v", err)
	}
	conn, err := harness.DialThroughSOCKS(inboundAddr, host, port, 10*time.Second)
	if err != nil {
		t.Fatalf("DialThroughSOCKS to %s:%d via sing-box: %v", host, port, err)
	}
	defer conn.Close()

	status, body, err := harness.FetchHTTPS(conn, env.EgressReflectorURL, 15*time.Second)
	if err != nil {
		t.Fatalf("FetchHTTPS %s: %v", env.EgressReflectorURL, err)
	}
	if status != 200 {
		t.Errorf("egress reflector returned status %d (want 200); body=%q", status, body)
	}
	t.Logf("egress reflector body: %q", body)

	ip := extractIPv4(body)
	if ip == "" {
		t.Errorf("could not extract IPv4 from reflector body %q — pick a reflector that returns just the IP (e.g. https://api.ipify.org)", body)
	} else if !env.EgressMatches(ip) {
		t.Errorf("egress IP %s is not in KARING_EGRESS_CIDR %v — request did not flow through Karing's tunnel", ip, env.KaringEgressCIDR)
	}

	verifyOutbound(t, ctx, clashClient, host, port, "karing")
}

// runDirectCase drives a 127.0.0.1:directPort CONNECT and asserts both the
// magic line from our local TagListener AND the clash-api outbound match
// "direct".
func runDirectCase(t *testing.T, ctx context.Context, clashClient *probe.ClashClient, inboundAddr string, directPort int) {
	t.Helper()
	conn, err := harness.DialThroughSOCKS(inboundAddr, "127.0.0.1", uint16(directPort), 5*time.Second)
	if err != nil {
		t.Fatalf("DialThroughSOCKS direct: %v", err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatalf("read direct tag: %v", err)
	}
	got := strings.TrimRight(string(buf[:n]), "\r\n")
	want := "TAG=direct-target"
	if got != want {
		t.Errorf("direct tag: got %q, want %q", got, want)
	}
	verifyOutbound(t, ctx, clashClient, "127.0.0.1", uint16(directPort), "direct")
}

// runOpenVPNCase opens a TCP CONNECT to the corp endpoint via sing-box,
// expecting the openvpn-corp-x outbound to handle it. There is no egress
// IP reflector inside corp networks, so the case proves only "the SOCKS
// reply was 0x00 success" + "clash-api reports outbound=openvpn-corp-x".
// Together that implies sing-box selected the right outbound AND the
// outbound's bind_interface dial reached the destination.
func runOpenVPNCase(t *testing.T, ctx context.Context, clashClient *probe.ClashClient, inboundAddr string, env harness.FullEnv) {
	t.Helper()
	if env.OpenVPNTestHost == "" {
		t.Skip("OPENVPN_TEST_HOST is empty — fill in to enable this case")
	}
	conn, err := harness.DialThroughSOCKS(inboundAddr, env.OpenVPNTestHost, uint16(env.OpenVPNTestPort), 15*time.Second)
	if err != nil {
		t.Fatalf("DialThroughSOCKS to %s:%d via openvpn-corp-x: %v", env.OpenVPNTestHost, env.OpenVPNTestPort, err)
	}
	defer conn.Close()
	verifyOutbound(t, ctx, clashClient, env.OpenVPNTestHost, uint16(env.OpenVPNTestPort), "openvpn-corp-x")
}

func verifyOutbound(t *testing.T, ctx context.Context, client *probe.ClashClient, host string, port uint16, wantOutbound string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	var lastErr string
	for time.Now().Before(deadline) {
		snap := client.Snapshot(ctx)
		if snap.Err != "" {
			lastErr = snap.Err
			time.Sleep(150 * time.Millisecond)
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
		time.Sleep(150 * time.Millisecond)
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

// splitHostPortDefault extracts host and port from a URL, defaulting the
// port when the URL relies on the scheme's standard.
func splitHostPortDefault(rawURL string, defaultPort uint16) (string, uint16, error) {
	if !strings.Contains(rawURL, "://") {
		rawURL = "https://" + rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", 0, err
	}
	host := u.Hostname()
	if host == "" {
		return "", 0, fmt.Errorf("url missing host: %q", rawURL)
	}
	if p := u.Port(); p != "" {
		port, err := strconv.Atoi(p)
		if err != nil || port <= 0 || port > 65535 {
			return "", 0, fmt.Errorf("bad port %q in %q", p, rawURL)
		}
		return host, uint16(port), nil
	}
	return host, defaultPort, nil
}

// extractIPv4 finds a dotted-quad IP in body. Robust to small wrappers
// like trailing newlines or surrounding whitespace; returns "" on miss.
func extractIPv4(body string) string {
	body = strings.TrimSpace(body)
	if ip := net.ParseIP(body); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	for _, field := range strings.FieldsFunc(body, func(r rune) bool {
		return r != '.' && (r < '0' || r > '9')
	}) {
		if ip := net.ParseIP(field); ip != nil && ip.To4() != nil {
			return ip.To4().String()
		}
	}
	return ""
}

// buildFullYAML produces the Layer-2 fixture using real port + adapter
// values from the env. Crucially:
//
//   - the karing client points at the user's real port (env.KaringPort)
//     so sing-box dials the live Karing SOCKS;
//   - the openvpn-corp-x tunnel client uses the user's real adapter
//     so sing-box's bind_interface outbound binds to that adapter's IP;
//   - the inbound is a SOCKS5 listener (no TUN) — keeps the test out of
//     the way of any production watchdog/Karing TUN that may be active;
//   - clash-api binds to a random port to avoid colliding with a
//     production watchdog on 9090;
//   - /dns is removed via override patch (same workaround as Layer 1)
//     to stay agnostic to the bundled sing-box version.
//
// When ovpnUp is false, the openvpn-corp-x client is omitted and the
// corp routing rule with it; otherwise the test case for OpenVPN is
// guaranteed to find a valid outbound.
func buildFullYAML(socksInPort, clashPort int, env harness.FullEnv, ovpnUp bool) string {
	var ovpnClient, ovpnRule, profileMembers string
	if ovpnUp {
		ovpnClient = fmt.Sprintf(`
  openvpn-corp-x:
    run_by: user
    type: tunnel
    kind: openvpn
    color: yellow
    adapter: %q
    adapter_watcher: true
    wait_for_up: 5s
`, env.OpenVPNAdapter)
		profileMembers = "[karing, openvpn-corp-x]"
		if env.OpenVPNTestHost != "" {
			ovpnRule = fmt.Sprintf(`
    - match: { domain_suffix: [%q] }
      outbound: via:openvpn-corp-x`, env.OpenVPNTestHost)
		}
	} else {
		profileMembers = "[karing]"
	}

	return fmt.Sprintf(`
singbox:
  config_mode: auto
  tun_interface: e2e-full-tun-unused
  effective_path: ./e2e-full.effective.json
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
  karing:
    run_by: user
    type: proxy
    kind: karing
    color: brightblue
    port: %d
    wait_for_up: 5s
%s
profiles:
  test: %s

default_profile: test

routing:
  default: via:karing
  rules:%s
    - match: { ip_cidr: ["127.0.0.0/8"] }
      outbound: direct
`, socksInPort, clashPort, env.KaringPort, ovpnClient, profileMembers, ovpnRule)
}
