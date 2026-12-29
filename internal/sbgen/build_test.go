package sbgen

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/vpnconfig"
)

var update = flag.Bool("update", false, "rewrite golden files instead of comparing")

func fixedHeader(t *testing.T) {
	t.Helper()
	restore := SetHeaderForTest("test", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	t.Cleanup(restore)
}

// goldenCheck reads (or rewrites under -update) testdata/<name>.golden.json
// and compares it byte-for-byte with got. Trailing whitespace is normalised
// to handle git autocrlf transforming the .golden.json on Windows checkouts.
func goldenCheck(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name+".golden.json")
	if *update {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run with -update to create)", path, err)
	}
	gotN := normaliseLineEndings(got)
	wantN := normaliseLineEndings(want)
	if string(gotN) != string(wantN) {
		t.Errorf("golden mismatch for %s\n--- want ---\n%s\n--- got ---\n%s", name, wantN, gotN)
	}
}

func normaliseLineEndings(b []byte) []byte {
	return []byte(strings.ReplaceAll(string(b), "\r\n", "\n"))
}

func tunnelClient(adapter string) config.ClientSpec {
	return config.ClientSpec{
		RunBy:   config.RunByUser,
		Type:    config.TypeTunnel,
		Adapter: adapter,
	}
}

func proxyClient(port int) config.ClientSpec {
	return config.ClientSpec{
		RunBy: config.RunByMaster,
		Type:  config.TypeProxy,
		Path:  "/bin/true",
		Port:  port,
	}
}

func sameAnyStrings(got any, want []string) bool {
	items, ok := got.([]any)
	if !ok || len(items) != len(want) {
		return false
	}
	for i, item := range items {
		if item != want[i] {
			return false
		}
	}
	return true
}

func routeRules(t *testing.T, out map[string]any) []any {
	t.Helper()
	route, ok := out["route"].(map[string]any)
	if !ok {
		t.Fatalf("route block missing or wrong type: %#v", out["route"])
	}
	rules := routeRulesAsAny(route["rules"])
	if len(rules) == 0 {
		t.Fatal("route.rules missing")
	}
	return rules
}

func ruleMap(t *testing.T, rule any) map[string]any {
	t.Helper()
	m, ok := rule.(map[string]any)
	if !ok {
		t.Fatalf("route rule has type %T, want map[string]any: %#v", rule, rule)
	}
	return m
}

func assertDNSStormGuard(t *testing.T, rule any) {
	t.Helper()
	m := ruleMap(t, rule)
	if !sameStringList(m["rule_set"], []string{DNSResolverRuleSetTag}) || !portIs53(m["port"]) || m["outbound"] != tagDirect {
		t.Fatalf("route rule = %#v, want canonical resolver bypass ({rule_set: [%s], port: 53 -> direct})", m, DNSResolverRuleSetTag)
	}
	if _, hasProc := m["process_name"]; hasProc {
		t.Fatalf("resolver bypass must not carry process_name (find_process removal): %#v", m)
	}
}

func assertTUNDNSRule(t *testing.T, rule any) {
	t.Helper()
	m := ruleMap(t, rule)
	if m["inbound"] != "tun-in" || !sameStringList(m["network"], []string{"tcp", "udp"}) || !portIs53(m["port"]) || m["outbound"] != tagDNS {
		t.Fatalf("route rule = %#v, want TUN DNS route to dns-out", m)
	}
}

func assertTUNPeerDNSRule(t *testing.T, rule any) {
	t.Helper()
	m := ruleMap(t, rule)
	if !isTUNPeerDNSRule(m) {
		t.Fatalf("route rule = %#v, want TUN peer DNS hijack (ip_cidr %s, port 53 -> dns-out)", m, tunDNSSubnet())
	}
}

func sameStringList(got any, want []string) bool {
	items := stringListField(got)
	if len(items) != len(want) {
		return false
	}
	for i, item := range items {
		if item != want[i] {
			return false
		}
	}
	return true
}

func managedCfg(clients map[string]config.ClientSpec, profile string, members []string) *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			ConfigMode:    config.SingBoxConfigModeAuto,
			TUNInterface:  "VPN Pilot (sing-box-tun)",
			EffectivePath: "./out.json",
			Cleanup:       config.CleanupAuto,
		},
		Clients:        clients,
		Profiles:       map[string][]string{profile: members},
		DefaultProfile: profile,
		ClashAPI:       config.ClashAPI{URL: config.DefaultClashAPIURL},
	}
}

func TestWriteNeverReplacesDirectory(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"client": proxyClient(7890)}, "p", []string{"client"})
	path := filepath.Join(t.TempDir(), "output")
	cfg.SingBox.EffectivePath = path
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := Write(cfg, "p", nil, path); err == nil {
		t.Error("Write accepted a directory as the output file")
	}
	if info, err := os.Stat(path); err != nil || !info.IsDir() {
		t.Fatal("output directory was removed or replaced")
	}
}

func TestBuild_DirectOnlyBootstrapWithoutProfile(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: config.DefaultTUNInterface,
		},
		Routing: config.Routing{Default: "direct"},
	}

	out, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	route := out["route"].(map[string]any)
	if route["final"] != tagDirect {
		t.Errorf("route.final = %v, want %q", route["final"], tagDirect)
	}
	outbounds := out["outbounds"].([]map[string]any)
	if len(outbounds) != 3 {
		t.Fatalf("outbounds len = %d, want dns+direct+block", len(outbounds))
	}
	if outbounds[0]["tag"] != tagDNS || outbounds[1]["tag"] != tagDirect || outbounds[2]["tag"] != tagBlock {
		t.Errorf("outbounds = %#v, want dns then direct then block", outbounds)
	}
}

func TestBuild_TUNDNSUsesBundledSingBoxDNSOutbound(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: config.DefaultTUNInterface,
		},
		Routing: config.Routing{Default: "direct"},
	}

	out, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	routeRules := routeRules(t, out)
	if len(routeRules) < 3 {
		t.Fatalf("route.rules len = %d, want peer-DNS + guard + TUN DNS route", len(routeRules))
	}
	assertTUNPeerDNSRule(t, routeRules[0])
	assertDNSStormGuard(t, routeRules[1])
	assertTUNDNSRule(t, routeRules[2])
	dns := out["dns"].(map[string]any)
	if dns["final"] != "local" {
		t.Fatalf("dns.final = %v, want local", dns["final"])
	}
}

func TestBuild_DNSStormGuardOrdering(t *testing.T) {
	cases := []struct {
		name    string
		clients map[string]config.ClientSpec
		members []string
	}{
		{
			name: "proxy-only",
			clients: map[string]config.ClientSpec{
				"karing": proxyClient(7890),
			},
			members: []string{"karing"},
		},
		{
			name: "tunnel-only",
			clients: map[string]config.ClientSpec{
				"ac-corp": tunnelClient("Cisco AnyConnect"),
			},
			members: []string{"ac-corp"},
		},
		{
			name: "mixed",
			clients: map[string]config.ClientSpec{
				"ac-corp": tunnelClient("Cisco AnyConnect"),
				"karing":  proxyClient(7890),
			},
			members: []string{"ac-corp", "karing"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := managedCfg(tc.clients, "p", tc.members)
			out, err := Build(cfg, "p", nil)
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			rules := routeRules(t, out)
			if len(rules) < 3 {
				t.Fatalf("route.rules len = %d, want peer-DNS + guard + TUN DNS route", len(rules))
			}
			assertTUNPeerDNSRule(t, rules[0])
			assertDNSStormGuard(t, rules[1])
			assertTUNDNSRule(t, rules[2])
		})
	}
}

func TestBuild_DefaultsStrictRouteOn(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: config.DefaultTUNInterface,
		},
		Routing: config.Routing{Default: "direct"},
	}

	out, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	inbound := out["inbounds"].([]map[string]any)[0]
	if inbound["strict_route"] != true {
		t.Fatalf("strict_route = %v, want true", inbound["strict_route"])
	}
}

func TestBuild_DefaultsTUNRouteAddressToIPv4SplitDefault(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:   config.SingBoxConfigModeAuto,
			TUNInterface: config.DefaultTUNInterface,
		},
		Routing: config.Routing{Default: "direct"},
	}

	out, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	inbound := out["inbounds"].([]map[string]any)[0]
	if !sameAnyStrings(inbound["route_address"], []string{"0.0.0.0/1", "128.0.0.0/1"}) {
		t.Fatalf("route_address = %#v, want IPv4 split default", inbound["route_address"])
	}
}

func TestBuild_EmptyTUNRouteAddressOmitsRouteAddress(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:      config.SingBoxConfigModeAuto,
			TUNInterface:    config.DefaultTUNInterface,
			TUNRouteAddress: []string{},
		},
		Routing: config.Routing{Default: "direct"},
	}

	out, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	inbound := out["inbounds"].([]map[string]any)[0]
	if _, ok := inbound["route_address"]; ok {
		t.Fatalf("route_address = %#v, want omitted", inbound["route_address"])
	}
}

func TestBuild_CustomTUNRouteAddress(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:      config.SingBoxConfigModeAuto,
			TUNInterface:    config.DefaultTUNInterface,
			TUNRouteAddress: []string{"10.0.0.0/8", "192.168.0.0/16"},
		},
		Routing: config.Routing{Default: "direct"},
	}

	out, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	inbound := out["inbounds"].([]map[string]any)[0]
	if !sameAnyStrings(inbound["route_address"], []string{"10.0.0.0/8", "192.168.0.0/16"}) {
		t.Fatalf("route_address = %#v, want custom CIDRs", inbound["route_address"])
	}
}

func TestBuild_EmitsDNSOutboundForBundledSingBox(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": proxyClient(3067),
	}, "p", []string{"karing"})

	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	for _, ob := range out["outbounds"].([]map[string]any) {
		if ob["type"] == "dns" && ob["tag"] == tagDNS {
			return
		}
	}
	t.Fatalf("dns outbound missing: %#v", out["outbounds"])
}

func TestBuild_UsesConfiguredSingBoxLogLevel(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{}, "p", nil)
	cfg.SingBox.LogLevel = config.SingBoxLogWarn
	cfg.Profiles = map[string][]string{}
	cfg.DefaultProfile = ""

	got, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	logBlock, ok := got["log"].(map[string]any)
	if !ok {
		t.Fatalf("log block missing or wrong type: %#v", got["log"])
	}
	if logBlock["level"] != config.SingBoxLogWarn {
		t.Fatalf("log.level = %v, want warn", logBlock["level"])
	}
}

func TestBuild_TunnelOnlyGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "corp", []string{"ac-corp"})

	out, err := Build(cfg, "corp", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	merged, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	rendered, err := Render(merged)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	goldenCheck(t, "preset-tunnel-only", rendered)
}

func TestBuild_ProxyOnlyGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": proxyClient(7890),
	}, "proxy", []string{"karing"})

	out, _ := Build(cfg, "proxy", nil)
	rendered, _ := Render(out)
	goldenCheck(t, "preset-proxy-only", rendered)
}

func TestBuild_MixedGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
		"karing":  proxyClient(7890),
	}, "mixed", []string{"ac-corp", "karing"})

	out, _ := Build(cfg, "mixed", nil)
	rendered, _ := Render(out)
	goldenCheck(t, "preset-mixed", rendered)
}

func TestBuild_AutoBootstrapOpenVPNIPGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(map[string]config.ClientSpec{
		"openvpn": {
			RunBy:   config.RunByUser,
			Type:    config.TypeTunnel,
			Kind:    config.KindOpenVPN,
			Adapter: "OpenVPN TAP-Windows6",
		},
	}, "corp", []string{"openvpn"})
	cfg.Routing.AutoBootstrap = true

	out, err := Build(cfg, "corp", []vpnconfig.Profile{{
		Type:    "openvpn",
		Path:    "corp.ovpn",
		Remotes: []vpnconfig.Endpoint{{Host: "198.51.100.10", Port: "1194"}},
	}})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rules := routeRules(t, out)
	if len(rules) < 4 || ruleMap(t, rules[3])["outbound"] != tagDirect {
		t.Fatalf("bootstrap route rule missing after peer-DNS, guard and TUN DNS rules: %#v", rules)
	}
	if got := ruleMap(t, rules[3])["ip_cidr"].([]any)[0]; got != "198.51.100.10/32" {
		t.Fatalf("bootstrap ip_cidr = %v, want 198.51.100.10/32", got)
	}
	rendered, err := Render(out)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	goldenCheck(t, "preset-auto-bootstrap-openvpn-ip", rendered)
}

func TestBuild_AutoBootstrapAnyConnectDomainGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": {
			RunBy:   config.RunByUser,
			Type:    config.TypeTunnel,
			Kind:    config.KindCisco,
			Adapter: "Cisco AnyConnect",
		},
	}, "corp", []string{"ac-corp"})
	cfg.Routing.AutoBootstrap = true

	out, err := Build(cfg, "corp", []vpnconfig.Profile{{
		Type:  "anyconnect",
		Path:  "AC_PROFILE.xml",
		Hosts: []string{"Corp VPN", "vpn.corp.example.com"},
	}})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rules := routeRules(t, out)
	if got := ruleMap(t, rules[3])["domain_suffix"].([]any)[0]; got != "vpn.corp.example.com" {
		t.Fatalf("bootstrap domain route = %v, want vpn.corp.example.com", got)
	}
	dns := out["dns"].(map[string]any)
	dnsRules := dns["rules"].([]map[string]any)
	if got := dnsRules[0]["server"]; got != "bootstrap-direct" {
		t.Fatalf("first dns rule server = %v, want bootstrap-direct", got)
	}
	servers := dns["servers"].([]map[string]any)
	if len(servers) != 2 || servers[1]["detour"] != tagDirect {
		t.Fatalf("bootstrap DNS server should be direct-detoured after local fallback: %#v", servers)
	}
	rendered, err := Render(out)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	goldenCheck(t, "preset-auto-bootstrap-anyconnect-domain", rendered)
}

func TestBuild_StrictRouteOnGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(nil, "p", nil)
	cfg.SingBox.TUNStrictRoute = config.BoolPtr(true)
	cfg.Profiles = map[string][]string{}
	cfg.DefaultProfile = ""

	out, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	inbound := out["inbounds"].([]map[string]any)[0]
	if inbound["strict_route"] != true {
		t.Fatalf("strict_route = %v, want true", inbound["strict_route"])
	}
	rendered, err := Render(out)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	goldenCheck(t, "preset-strict-route-on", rendered)
}

func TestBuild_StrictRouteOffGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(nil, "p", nil)
	cfg.SingBox.TUNStrictRoute = config.BoolPtr(false)
	cfg.Profiles = map[string][]string{}
	cfg.DefaultProfile = ""

	out, err := Build(cfg, "", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	inbound := out["inbounds"].([]map[string]any)[0]
	if inbound["strict_route"] != false {
		t.Fatalf("strict_route = %v, want false", inbound["strict_route"])
	}
	rendered, err := Render(out)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	goldenCheck(t, "preset-strict-route-off", rendered)
}

// TestBuild_MixedWithRulesGolden covers the J5 route-rules pipeline:
// routing.default + rules[] with domain_suffix, ip_cidr, geoip, and
// process_name matchers each mapping to a different outbound ref.
func TestBuild_MixedWithRulesGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
		"karing":  proxyClient(7890),
	}, "corp", []string{"ac-corp", "karing"})
	cfg.Routing = config.Routing{
		Default: "via:ac-corp",
		Rules: []config.RouteRule{
			{
				Match:    config.RouteMatch{DomainSuffix: []string{".corp.example.com"}},
				Outbound: "via:ac-corp",
			},
			{
				Match:    config.RouteMatch{IPCidr: []string{"10.0.0.0/8", "172.16.0.0/12"}},
				Outbound: "via:ac-corp",
			},
			{
				Match:    config.RouteMatch{IPCidr: []string{"192.168.0.0/16"}},
				Outbound: "direct",
			},
			{
				Match:    config.RouteMatch{GeoIP: []string{"ru"}},
				Outbound: "block",
			},
			{
				Match:    config.RouteMatch{ProcessName: []string{"teams.exe"}},
				Outbound: "via:ac-corp",
			},
		},
	}

	out, err := Build(cfg, "corp", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	merged, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	rendered, err := Render(merged)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	goldenCheck(t, "preset-mixed-with-rules", rendered)
}

// TestBuild_SplitDNSGolden covers the J5 dns pipeline: per-server detour
// (split-DNS) + dns.rules[] mapping domain_suffix to server tag.
func TestBuild_SplitDNSGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "corp", []string{"ac-corp"})
	cfg.DNS = config.DNS{
		Servers: []config.DNSServer{
			{Tag: "public", Address: "1.1.1.1"},
			{Tag: "corp", Address: "10.1.1.1", Detour: "via:ac-corp"},
		},
		Rules: []config.DNSRule{
			{DomainSuffix: []string{".corp.example.com"}, Server: "corp"},
		},
	}

	out, err := Build(cfg, "corp", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rendered, err := Render(out)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	goldenCheck(t, "preset-split-dns", rendered)
}

// TestBuild_DNSServersUseSingBox111LegacyFormat verifies sbgen emits the
// sing-box 1.11.x legacy DNS server shape: a single `address` field whose
// scheme prefix (https://, tls://, quic://, …) selects the server type, with
// a bare host[:port] meaning UDP and `local`/`fakeip` passed through verbatim.
//
// We deliberately stay on the 1.11.x format (see dnsServerFor in build.go and
// CLAUDE.md "Версия pinned 1.11.15" / B8): the 1.12+ typed shape
// (type/server[/server_port|path]) comes bundled with the removal of the
// `dns`/`block` legacy outbounds this project still relies on. When the
// generator is migrated to 1.13+, rewrite this test for the typed shape.
func TestBuild_DNSServersUseSingBox111LegacyFormat(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": proxyClient(3067),
	}, "proxy", []string{"karing"})
	cfg.DNS = config.DNS{
		Servers: []config.DNSServer{
			{Tag: "public", Address: "https://1.1.1.1/dns-query", Detour: "via:karing"},
			{Tag: "udp-alt", Address: "8.8.8.8:5353"},
			{Tag: "local", Address: "local"},
		},
	}

	out, err := Build(cfg, "proxy", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	servers := out["dns"].(map[string]any)["servers"].([]map[string]any)

	// 1.12+ typed fields must NOT leak onto any legacy-format server entry.
	typedFields := []string{"type", "server", "server_port", "path"}
	assertNoTypedFields := func(idx int) {
		for _, k := range typedFields {
			if _, has := servers[idx][k]; has {
				t.Fatalf("1.12+ typed field %q leaked on legacy server[%d]: %#v", k, idx, servers[idx])
			}
		}
	}

	// https: scheme encoded in `address`; detour resolved from via:<client>.
	if got := servers[0]; got["address"] != "https://1.1.1.1/dns-query" || got["detour"] != "karing" || got["tag"] != "public" {
		t.Fatalf("https server = %#v, want address=https://1.1.1.1/dns-query detour=karing tag=public", got)
	}
	assertNoTypedFields(0)

	// bare host:port => UDP, encoded verbatim in `address`, no detour.
	if got := servers[1]; got["address"] != "8.8.8.8:5353" || got["tag"] != "udp-alt" {
		t.Fatalf("udp server = %#v, want address=8.8.8.8:5353 tag=udp-alt", got)
	}
	assertNoTypedFields(1)

	// `local` token passed through unchanged.
	if got := servers[2]; got["address"] != "local" || got["tag"] != "local" {
		t.Fatalf("local server = %#v, want address=local tag=local", got)
	}
	assertNoTypedFields(2)
}

func TestBuild_DNSServerMalformedViaKeyFromYAML(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	raw := []byte(`singbox:
  path: ./sing-box/sing-box.exe
  config_mode: auto
clients:
  karing:
    run_by: user
    type: proxy
    port: 3067
profiles:
  proxy: [karing]
default_profile: proxy
dns:
  servers:
    - { tag: public, address: "https://1.1.1.1/dns-query", via:karing }
`)
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, warnings, err := config.Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(warnings) == 0 || !strings.Contains(strings.Join(warnings, "\n"), `parsed as "via: karing"`) {
		t.Fatalf("missing malformed via warning: %#v", warnings)
	}
	out, err := Build(cfg, "proxy", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	servers := out["dns"].(map[string]any)["servers"].([]map[string]any)
	if got := servers[0]; got["detour"] != "karing" {
		t.Fatalf("DNS server = %#v, want detour=karing", got)
	}
}

func TestBuild_UnknownProfile(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{}, "corp", []string{})
	_, err := Build(cfg, "missing", nil)
	if err == nil {
		t.Fatal("expected error for unknown profile")
	}
}

func TestBuild_RejectsExternalMode(t *testing.T) {
	cfg := &config.Config{SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeManual}}
	_, err := Build(cfg, "any", nil)
	if err == nil {
		t.Fatal("expected error when called in manual config mode")
	}
}

func TestBuild_RoutingDefaultDirect(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": proxyClient(7890),
	}, "p", []string{"karing"})
	cfg.Routing.Default = "direct"

	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	route := out["route"].(map[string]any)
	if route["final"] != tagDirect {
		t.Errorf("route.final = %v, want %q", route["final"], tagDirect)
	}
}

func TestBuild_RoutingDefaultViaClient(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
		"karing":  proxyClient(7890),
	}, "mix", []string{"ac-corp", "karing"})
	cfg.Routing.Default = "via:karing"

	out, _ := Build(cfg, "mix", nil)
	route := out["route"].(map[string]any)
	if route["final"] != "karing" {
		t.Errorf("route.final = %v, want karing", route["final"])
	}
}

func TestBuild_AccessGroupsCompileSplitRoutingAndDNS(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing":  proxyClient(3067),
		"openvpn": tunnelClient("OpenVPN TAP-Windows6"),
	}, "default", []string{"karing", "openvpn"})
	cfg.AccessGroups = map[string]config.AccessGroup{
		"corporate": {
			Via:     "openvpn",
			Domains: []string{"corp-y.example"},
			IPCidrs: []string{"10.0.0.0/8"},
			DNS: config.AccessGroupDNS{
				Servers: []string{"10.1.1.1"},
			},
		},
		"public": {
			Via:     "karing",
			Default: true,
			DNS: config.AccessGroupDNS{
				Servers: []string{"1.1.1.1"},
			},
		},
	}

	out, err := Build(cfg, "default", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	route := out["route"].(map[string]any)
	if route["final"] != "karing" {
		t.Fatalf("route.final = %v, want karing", route["final"])
	}
	rules := routeRulesAsAny(route["rules"])
	if len(rules) < 5 {
		t.Fatalf("route rules len = %d, want peer-dns + guard + hijack + access group rules", len(rules))
	}
	if ruleMap(t, rules[3])["outbound"] != "openvpn" || ruleMap(t, rules[4])["outbound"] != "openvpn" {
		t.Fatalf("access group route rules = %#v", rules)
	}
	dns := out["dns"].(map[string]any)
	servers := dns["servers"].([]map[string]any)
	if len(servers) != 2 {
		t.Fatalf("dns servers len = %d, want 2", len(servers))
	}
	if servers[0]["detour"] != "openvpn" || servers[1]["detour"] != "karing" {
		t.Fatalf("dns servers detours = %#v", servers)
	}
	dnsRules := dns["rules"].([]map[string]any)
	if len(dnsRules) != 1 || dnsRules[0]["server"] != "ag-corporate" {
		t.Fatalf("dns rules = %#v", dnsRules)
	}
}

func TestBuild_RoutingFallbackPicksFirstTunnel(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing":  proxyClient(7890),
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "mix", []string{"karing", "ac-corp"}) // proxy listed first

	out, _ := Build(cfg, "mix", nil)
	route := out["route"].(map[string]any)
	// Fallback skips proxy and picks first tunnel.
	if route["final"] != "ac-corp" {
		t.Errorf("route.final = %v, want ac-corp (first tunnel preferred over proxy)", route["final"])
	}
}

func TestRender_DeterministicAcrossRuns(t *testing.T) {
	fixedHeader(t)
	in := map[string]any{
		"z": []any{1, 2, 3},
		"a": map[string]any{"q": "1", "p": "2", "m": map[string]any{"y": 1, "x": 2}},
	}
	r1, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := Render(in)
	if err != nil {
		t.Fatal(err)
	}
	if string(r1) != string(r2) {
		t.Errorf("Render not deterministic\n--- run 1 ---\n%s\n--- run 2 ---\n%s", r1, r2)
	}
}

// TestBuild_DiscoverParseRoundTrip checks that for each generator preset the
// resulting JSON parses cleanly through discover.ParseSingBoxConfig and
// surfaces the expected TUNInterfaceName and bind_interface set. Guards the
// J3.4 invariant: generator output stays in sync with the doctor's
// JSON-introspection layer.
func TestBuild_DiscoverParseRoundTrip(t *testing.T) {
	cases := []struct {
		name      string
		clients   map[string]config.ClientSpec
		members   []string
		wantTUN   string
		wantBinds []string
	}{
		{
			name: "tunnel-only",
			clients: map[string]config.ClientSpec{
				"ac-corp": tunnelClient("Cisco AnyConnect"),
			},
			members:   []string{"ac-corp"},
			wantTUN:   "VPN Pilot (sing-box-tun)",
			wantBinds: []string{"Cisco AnyConnect"},
		},
		{
			name: "proxy-only",
			clients: map[string]config.ClientSpec{
				"karing": proxyClient(7890),
			},
			members:   []string{"karing"},
			wantTUN:   "VPN Pilot (sing-box-tun)",
			wantBinds: nil, // no bind_interface for proxy
		},
		{
			name: "mixed",
			clients: map[string]config.ClientSpec{
				"ac-corp": tunnelClient("Cisco AnyConnect"),
				"ov-home": tunnelClient("OV-Home"),
				"karing":  proxyClient(7890),
			},
			members:   []string{"ac-corp", "ov-home", "karing"},
			wantTUN:   "VPN Pilot (sing-box-tun)",
			wantBinds: []string{"Cisco AnyConnect", "OV-Home"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := managedCfg(tc.clients, "p", tc.members)
			tmp := filepath.Join(t.TempDir(), "effective.json")
			// Keep EffectivePath aligned with the write target: Write() seeds
			// the referenced rule-set files next to EffectivePath, and a
			// mismatch would drop them into the package directory.
			cfg.SingBox.EffectivePath = tmp
			if err := Write(cfg, "p", nil, tmp); err != nil {
				t.Fatalf("Write: %v", err)
			}
			info, err := discover.ParseSingBoxConfig(tmp)
			if err != nil {
				t.Fatalf("ParseSingBoxConfig: %v", err)
			}
			if info.TUNInterfaceName != tc.wantTUN {
				t.Errorf("TUNInterfaceName = %q, want %q", info.TUNInterfaceName, tc.wantTUN)
			}
			if len(info.BindInterfaces) != len(tc.wantBinds) {
				t.Fatalf("BindInterfaces = %v, want %v", info.BindInterfaces, tc.wantBinds)
			}
			for _, want := range tc.wantBinds {
				if !info.HasBindInterface(want) {
					t.Errorf("BindInterfaces missing %q (got %v)", want, info.BindInterfaces)
				}
			}
		})
	}
}

// TestBuild_AutoProcessBypass_AppendedAfterUserRules pins the Cross-VPN
// trampoline ordering invariant: sbgen auto-emits the client-endpoint bypass
// rule (rule_set → direct; destination-based since the find_process removal)
// whenever an active-profile client's kind has a known executable list, AND
// that rule sits AFTER the user's destination rules. A regression that
// placed the auto rule before user rules would silently break
// karing→corp-y.example routing — the bypass would catch first and send direct,
// defeating the via:openvpn-corp intent.
func TestBuild_AutoProcessBypass_AppendedAfterUserRules(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": {
			RunBy: config.RunByUser,
			Type:  config.TypeProxy,
			Kind:  config.KindKaring,
			Port:  3067,
		},
		"openvpn-corp": {
			RunBy:   config.RunByUser,
			Type:    config.TypeTunnel,
			Kind:    config.KindOpenVPN,
			Adapter: "OpenVPN TAP-Windows6",
		},
	}, "test", []string{"karing", "openvpn-corp"})
	cfg.Routing.Rules = []config.RouteRule{
		{
			Match:    config.RouteMatch{DomainSuffix: []string{"corp.example.com"}},
			Outbound: "via:openvpn-corp",
		},
	}

	out, err := Build(cfg, "test", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rules := routeRules(t, out)

	domainIdx, autoIdx := -1, -1
	for i, r := range rules {
		m := ruleMap(t, r)
		if ds, ok := m["domain_suffix"].([]any); ok && len(ds) > 0 && ds[0] == "corp.example.com" {
			domainIdx = i
		}
		if m["outbound"] == tagDirect && sameStringList(m["rule_set"], []string{ClientEndpointRuleSetTag}) {
			autoIdx = i
		}
	}
	if domainIdx < 0 {
		t.Fatalf("expected domain_suffix=corp.example.com rule in route.rules: %#v", rules)
	}
	if autoIdx < 0 {
		t.Fatalf("expected client-endpoint bypass rule (rule_set %s → direct): %#v", ClientEndpointRuleSetTag, rules)
	}
	if domainIdx >= autoIdx {
		t.Errorf("Cross-VPN trampoline order violated: domain rule at index %d must precede auto-bypass at index %d (otherwise karing → corp.example.com silently goes direct)", domainIdx, autoIdx)
	}

	// The scanner catalog carries every executable of the TUNNEL client. The
	// proxy client is deliberately absent: it is the pilot's upstream, so the
	// whole machine's traffic shows up on its sockets and learning from it
	// converts ordinary sites into direct-egress rules (2026-09-15 leak).
	wantProcs := []string{
		"OpenVPNConnect.exe",
		"openvpn-gui.exe", "openvpn.exe", "openvpnserv.exe", "openvpnserv2.exe",
		"ovpnagent.exe",
	}
	gotProcs := AutoBypassProcessNames(cfg, "test")
	if len(gotProcs) != len(wantProcs) {
		t.Fatalf("scanner catalog mismatch:\ngot:  %v\nwant: %v", gotProcs, wantProcs)
	}
	for i, w := range wantProcs {
		if !strings.EqualFold(gotProcs[i], w) {
			t.Fatalf("scanner catalog mismatch:\ngot:  %v\nwant: %v", gotProcs, wantProcs)
		}
	}
}

// TestBuild_AutoProcessBypass_OptOut verifies that
// routing.auto_process_bypass: false cleanly suppresses the auto rule.
// User's manual rules (if any) remain untouched.
func TestBuild_AutoProcessBypass_OptOut(t *testing.T) {
	off := false
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": {
			RunBy: config.RunByUser,
			Type:  config.TypeProxy,
			Kind:  config.KindKaring,
			Port:  3067,
		},
	}, "test", []string{"karing"})
	cfg.Routing.AutoProcessBypass = &off

	out, err := Build(cfg, "test", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	for _, r := range routeRules(t, out) {
		m := ruleMap(t, r)
		if sameStringList(m["rule_set"], []string{ClientEndpointRuleSetTag}) {
			t.Errorf("opt-out failed: client-endpoint bypass rule emitted despite auto_process_bypass=false: %#v", m)
		}
	}
}

// TestBuild_AutoProcessBypass_GenericKindSkipped ensures the auto-emit is
// suppressed when the profile only contains clients with unknown kinds —
// the endpoint scanner would have no executables to attribute, so the
// rule-set could never match anything.
func TestBuild_AutoProcessBypass_GenericKindSkipped(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"unknown-proxy": {
			RunBy: config.RunByUser,
			Type:  config.TypeProxy,
			Kind:  config.KindGeneric,
			Port:  9999,
		},
	}, "test", []string{"unknown-proxy"})

	out, err := Build(cfg, "test", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	for _, r := range routeRules(t, out) {
		m := ruleMap(t, r)
		if sameStringList(m["rule_set"], []string{ClientEndpointRuleSetTag}) {
			t.Errorf("unexpected client-endpoint bypass rule in all-generic profile: %#v", m)
		}
	}
}

// B50.2: dns.force_system_resolver emits the DoH/DoT reject pair right after
// the storm-guard + TUN-DNS rules, and the rules survive applyOverrides
// (B20: ensureDNSStormGuard drops index 0 - unit-testing Build alone is not
// enough, so the test also goes through RenderEffective).
func TestBuild_DoHBlockRulesWhenForced(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	cfg.DNS.ForceSystemResolver = true

	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	rules := routeRules(t, out)
	if len(rules) < 5 {
		t.Fatalf("route.rules len = %d, want peer-dns + storm-guard + tun-dns + 2 DoH rules", len(rules))
	}
	assertTUNPeerDNSRule(t, rules[0])
	assertDNSStormGuard(t, rules[1])
	assertTUNDNSRule(t, rules[2])

	dom := ruleMap(t, rules[3])
	if dom["outbound"] != "block" {
		t.Fatalf("doh domain rule outbound = %v, want block", dom["outbound"])
	}
	domains, _ := dom["domain_suffix"].([]any)
	if !anyContains(domains, "dns.google") || !anyContains(domains, "cloudflare-dns.com") {
		t.Fatalf("doh domain rule suffixes = %v", domains)
	}
	ports, _ := dom["port"].([]any)
	if !anyContains(ports, 443) || !anyContains(ports, 853) {
		t.Fatalf("doh domain rule ports = %v, want 443+853", ports)
	}

	ips := ruleMap(t, rules[4])
	if ips["outbound"] != "block" {
		t.Fatalf("doh ip rule outbound = %v, want block", ips["outbound"])
	}
	cidrs, _ := ips["ip_cidr"].([]any)
	if !anyContains(cidrs, "1.1.1.1/32") || !anyContains(cidrs, "8.8.8.8/32") {
		t.Fatalf("doh ip rule cidrs = %v", cidrs)
	}

	// Survival through applyOverrides (the rendered effective config is what
	// sing-box actually loads).
	rendered, err := RenderEffective(cfg, "p", nil)
	if err != nil {
		t.Fatalf("RenderEffective: %v", err)
	}
	for _, want := range []string{`"dns.google"`, `"1.1.1.1/32"`} {
		if !strings.Contains(string(rendered), want) {
			t.Fatalf("rendered config lost DoH rule fragment %s", want)
		}
	}
}

func TestBuild_NoDoHBlockRulesByDefault(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	rendered, err := RenderEffective(cfg, "p", nil)
	if err != nil {
		t.Fatalf("RenderEffective: %v", err)
	}
	if strings.Contains(string(rendered), "dns.google") || strings.Contains(string(rendered), "1.1.1.1/32") {
		t.Fatalf("DoH block rules must be opt-in; rendered config contains them")
	}
}

func anyContains(list []any, want any) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}

// admin_bypass_hosts: bare IPs and explicit excludes both land in the tun
// inbound route_exclude_address (normalized to host-CIDR, deduped), so
// auto_route skips a TUN route for them and the OS sends them via the
// physical gateway, bypassing sing-box entirely.
func TestBuild_AdminBypassHostsExcludedFromTUN(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	cfg.SingBox.TUNRouteExcludeAddress = []string{"203.0.113.89/32"}
	cfg.SingBox.AdminBypassHosts = []string{
		"198.51.100.191",   // bare IPv4 -> /32
		"198.51.100.94/32", // already CIDR
		"203.0.113.89/32",  // dup of explicit exclude -> deduped
		"2001:db8::1",     // bare IPv6 -> /128
	}

	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	inb := out["inbounds"].([]map[string]any)
	var excl []any
	for _, in := range inb {
		if in["type"] == "tun" {
			excl, _ = in["route_exclude_address"].([]any)
		}
	}
	got := map[string]bool{}
	for _, v := range excl {
		got[v.(string)] = true
	}
	for _, want := range []string{"203.0.113.89/32", "198.51.100.191/32", "198.51.100.94/32", "2001:db8::1/128"} {
		if !got[want] {
			t.Errorf("route_exclude_address missing %q; got %v", want, excl)
		}
	}
	// 4 inputs, one is a dup of the explicit exclude -> 4 unique total.
	if len(excl) != 4 {
		t.Fatalf("want 4 unique exclude entries (dedup), got %d: %v", len(excl), excl)
	}
}

func TestBuild_NoExcludeAddressWhenEmpty(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{"karing": proxyClient(7890)}, "p", []string{"karing"})
	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range out["inbounds"].([]map[string]any) {
		if in["type"] == "tun" {
			if _, present := in["route_exclude_address"]; present {
				t.Fatalf("route_exclude_address must be omitted when empty")
			}
		}
	}
}

func TestBuild_RouteRuleTagOutboundRef(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "corp", []string{"ac-corp"})
	cfg.SingBox.Overrides = config.Overrides{
		ExtraOutbounds: []map[string]any{
			{"type": "socks", "tag": "ru-exit", "server": "203.0.113.7", "server_port": 1080},
		},
	}
	cfg.Routing.Rules = []config.RouteRule{
		{Match: config.RouteMatch{IPCidr: []string{"203.0.113.9/32"}}, Outbound: "tag:ru-exit"},
	}
	out, err := Build(cfg, "corp", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	route := out["route"].(map[string]any)
	found := false
	for _, r := range route["rules"].([]map[string]any) {
		if r["outbound"] == "ru-exit" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no route rule with outbound \"ru-exit\" in %v", route["rules"])
	}
}

func TestBuild_RouteRuleTagOutboundRefUnknownTag(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "corp", []string{"ac-corp"})
	cfg.Routing.Rules = []config.RouteRule{
		{Match: config.RouteMatch{IPCidr: []string{"203.0.113.9/32"}}, Outbound: "tag:missing"},
	}
	if _, err := Build(cfg, "corp", nil); err == nil || !strings.Contains(err.Error(), "unknown singbox.overrides.extra_outbounds tag") {
		t.Fatalf("Build error = %v, want unknown extra_outbounds tag", err)
	}
}

// B138: extra_outbounds are appended to the JSON verbatim, so a tag that
// differs from the reference only by whitespace must fail the build instead
// of emitting a rule that points at an outbound the config never declares.
func TestBuild_RouteRuleTagOutboundRefRejectsPaddedTag(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "corp", []string{"ac-corp"})
	cfg.SingBox.Overrides = config.Overrides{
		ExtraOutbounds: []map[string]any{
			{"type": "socks", "tag": "ru-exit ", "server": "203.0.113.7", "server_port": 1080},
		},
	}
	cfg.Routing.Rules = []config.RouteRule{
		{Match: config.RouteMatch{IPCidr: []string{"203.0.113.9/32"}}, Outbound: "tag:ru-exit"},
	}
	if _, err := Build(cfg, "corp", nil); err == nil || !strings.Contains(err.Error(), "unknown singbox.overrides.extra_outbounds tag") {
		t.Fatalf("Build error = %v, want the padded tag to stay unresolvable", err)
	}
}

// The auto bypass surface is destination-based since the find_process
// removal: the trampoline slot carries a rule-set reference instead of a
// process_name list, and the scanner catalog (AutoBypassProcessNames) always
// covers the full executable list of every known-kind client — user rules no
// longer subtract from it, because the names are scanner targets now, not
// emitted rule content.
func TestBuild_ClientEndpointBypassRuleAndScannerCatalog(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing":  {RunBy: config.RunByMaster, Type: config.TypeProxy, Kind: config.KindKaring, Path: "/bin/true", Port: 3067},
		"ac-corp": {RunBy: config.RunByUser, Type: config.TypeTunnel, Kind: config.KindCisco, Adapter: "Cisco AnyConnect"},
	}, "p", []string{"karing", "ac-corp"})

	rule := buildClientEndpointBypassRule(cfg, "p")
	if rule == nil {
		t.Fatal("client endpoint bypass rule missing")
	}
	if rule["outbound"] != tagDirect {
		t.Fatalf("bypass rule outbound = %v, want direct", rule["outbound"])
	}
	if tags := stringListField(rule["rule_set"]); len(tags) != 1 || tags[0] != ClientEndpointRuleSetTag {
		t.Fatalf("bypass rule rule_set = %v, want [%s]", rule["rule_set"], ClientEndpointRuleSetTag)
	}
	if _, hasProc := rule["process_name"]; hasProc {
		t.Fatalf("bypass rule must not carry process_name: %v", rule)
	}

	// The catalog covers TUNNEL clients only. A tunnel client's process dials
	// its own server and nothing else, so every address on its sockets is a
	// genuine bootstrap endpoint. A proxy client is the pilot's upstream and
	// therefore carries the whole machine's traffic — see the comment in
	// AutoBypassProcessNames for the leak this caused.
	names := AutoBypassProcessNames(cfg, "p")
	wantNames := []string{"vpnagent.exe", "vpncli.exe", "vpnui.exe"}
	if len(names) != len(wantNames) {
		t.Fatalf("scanner catalog = %v, want %v (tunnel client only)", names, wantNames)
	}
	for i, w := range wantNames {
		if !strings.EqualFold(names[i], w) {
			t.Fatalf("scanner catalog = %v, want %v", names, wantNames)
		}
	}
	for _, n := range names {
		if strings.HasPrefix(strings.ToLower(n), "karing") {
			t.Fatalf("scanner catalog includes the proxy underlay %q: every site the machine visits "+
				"appears on its sockets and would be learned as a direct-egress rule", n)
		}
	}

	// Opt-out kills both the rule and the catalog.
	off := false
	cfg.Routing.AutoProcessBypass = &off
	if buildClientEndpointBypassRule(cfg, "p") != nil {
		t.Fatal("opt-out must remove the bypass rule")
	}
	if AutoBypassProcessNames(cfg, "p") != nil {
		t.Fatal("opt-out must empty the scanner catalog")
	}
}

// B102: a config that asks for nothing DNS-specific (no dns:, no access
// groups, no bootstrap domains) still has to produce a DNS section the pinned
// sing-box accepts. The 1.12 typed form `{"type":"local"}` decodes as an
// unknown field in 1.11.15 — `dns.servers[0].type: json: unknown field "type"`
// — so the minimal/first-run config was the one shape that could not start at
// all. Guard the legacy form until the 1.13 rewrite (B8) moves the whole
// schema over at once.
func TestBuild_MinimalConfigEmitsLegacyLocalDNSServer(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": proxyClient(7890),
	}, "p", []string{"karing"})

	out, err := Build(cfg, "p", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	dns, ok := out["dns"].(map[string]any)
	if !ok {
		t.Fatalf("no dns section in %v", out)
	}
	servers, ok := dns["servers"].([]map[string]any)
	if !ok || len(servers) != 1 {
		t.Fatalf("dns.servers = %v, want exactly one default server", dns["servers"])
	}
	if _, typed := servers[0]["type"]; typed {
		t.Fatalf("dns.servers[0] carries the 1.12 typed key: %v (1.11.15 refuses to decode it)", servers[0])
	}
	if servers[0]["address"] != "local" {
		t.Fatalf("dns.servers[0].address = %v, want \"local\" (system resolver, legacy 1.11 form)", servers[0]["address"])
	}
}
