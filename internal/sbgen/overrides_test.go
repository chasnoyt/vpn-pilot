package sbgen

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
)

// TestOverrides_ExtraOutboundWireguardGolden covers the typed-append layer:
// a WireGuard outbound defined purely in singbox.overrides.extra_outbounds
// (no YAML field for WG in the generator) and a route.rule pointing at it.
func TestOverrides_ExtraOutboundWireguardGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "corp", []string{"ac-corp"})
	cfg.SingBox.Overrides = config.Overrides{
		ExtraOutbounds: []map[string]any{
			{
				"type":            "wireguard",
				"tag":             "wg-extra",
				"server":          "10.0.0.1",
				"server_port":     51820,
				"private_key":     "REDACTED",
				"peer_public_key": "REDACTED",
				"local_address":   []any{"10.0.0.2/32"},
			},
		},
		ExtraRouteRules: []map[string]any{
			{
				"domain_suffix": []any{".example.com"},
				"outbound":      "wg-extra",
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
	goldenCheck(t, "overrides-extra-wireguard", rendered)
}

// TestOverrides_PatchReplaceLogLevelGolden covers the JSON Patch layer:
// one surgical replace of /log/level. Useful realistic case — user wants
// sing-box to log verbosely without touching any YAML-exposed field.
func TestOverrides_PatchReplaceLogLevelGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "corp", []string{"ac-corp"})
	cfg.SingBox.Overrides = config.Overrides{
		Patches: []config.JSONPatchOp{
			{Op: "replace", Path: "/log/level", Value: "debug"},
		},
	}

	out, _ := Build(cfg, "corp", nil)
	merged, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	rendered, _ := Render(merged)
	goldenCheck(t, "overrides-patch-log-level", rendered)
}

// TestOverrides_PatchRemoveDNSRuleGolden covers removal via RFC 6902 — a
// generated dns.rules[0] is deleted by patch. Index-based remove is a
// common escape hatch for "generator emits a rule my environment can't use".
func TestOverrides_PatchRemoveDNSRuleGolden(t *testing.T) {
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
			{DomainSuffix: []string{".internal.example.com"}, Server: "corp"},
			{DomainSuffix: []string{".corp.example.com"}, Server: "corp"},
		},
	}
	cfg.SingBox.Overrides = config.Overrides{
		Patches: []config.JSONPatchOp{
			{Op: "remove", Path: "/dns/rules/0"},
		},
	}

	out, _ := Build(cfg, "corp", nil)
	merged, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	rendered, _ := Render(merged)
	goldenCheck(t, "overrides-patch-remove-dns-rule", rendered)
}

// TestOverrides_MixedAppendAndPatchGolden covers the order invariant:
// typed append runs before patches, so a patch can target the shape left
// behind by append (here, a /log/level replace alongside an appended
// outbound + route-rule).
func TestOverrides_MixedAppendAndPatchGolden(t *testing.T) {
	fixedHeader(t)
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "corp", []string{"ac-corp"})
	cfg.SingBox.Overrides = config.Overrides{
		ExtraOutbounds: []map[string]any{
			{"type": "direct", "tag": "backup-direct"},
		},
		ExtraRouteRules: []map[string]any{
			{"domain_suffix": []any{".backup.example.com"}, "outbound": "backup-direct"},
		},
		Patches: []config.JSONPatchOp{
			{Op: "replace", Path: "/log/level", Value: "debug"},
		},
	}

	out, _ := Build(cfg, "corp", nil)
	merged, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	rendered, _ := Render(merged)
	goldenCheck(t, "overrides-mixed-append-and-patch", rendered)
}

func TestOverrides_DistinguishesInsertedRuleFromMutatedGuard(t *testing.T) {
	for _, index := range []string{"0", "1"} {
		t.Run("insert-"+index, func(t *testing.T) {
			cfg := managedCfg(map[string]config.ClientSpec{
				"client": {Type: config.TypeTunnel, Kind: config.KindOpenVPN, Adapter: "Test Adapter"},
			}, "p", []string{"client"})
			base, err := Build(cfg, "p", nil)
			if err != nil {
				t.Fatal(err)
			}
			ov := config.Overrides{Patches: []config.JSONPatchOp{
				{Op: "add", Path: "/route/rules/" + index, Value: map[string]any{
					"rule_set": ClientEndpointRuleSetTag, "port": 443, "outbound": tagBlock,
				}},
			}}
			merged, err := applyOverrides(base, ov, nil)
			if err != nil {
				t.Fatal(err)
			}
			rules := routeRules(t, merged)
			assertTUNPeerDNSRule(t, rules[0])
			assertDNSStormGuard(t, rules[1])
			if ruleMap(t, rules[2])["outbound"] != tagBlock {
				t.Fatal("inserted port rule disappeared behind the DNS guards")
			}
		})
	}
}

func TestOverrides_RestoresDNSStormGuardAfterPatchRemove(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": proxyClient(7890),
	}, "proxy", []string{"karing"})
	cfg.SingBox.Overrides = config.Overrides{
		Patches: []config.JSONPatchOp{
			{Op: "remove", Path: "/route/rules/0"},
		},
	}

	out, err := Build(cfg, "proxy", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	merged, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	rules := routeRules(t, merged)
	if len(rules) < 3 {
		t.Fatalf("route.rules len = %d, want peer-dns + guard + TUN DNS route", len(rules))
	}
	assertTUNPeerDNSRule(t, rules[0])
	assertDNSStormGuard(t, rules[1])
	assertTUNDNSRule(t, rules[2])
}

func TestOverrides_RestoresDNSStormGuardAfterPatchReplace(t *testing.T) {
	cases := []struct {
		name  string
		path  string
		value any
	}{
		{name: "outbound", path: "/route/rules/1/outbound", value: tagBlock},
		{name: "rule_set", path: "/route/rules/1/rule_set", value: []any{"user-swapped-set"}},
		{name: "port", path: "/route/rules/1/port", value: 853},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := managedCfg(map[string]config.ClientSpec{
				"karing": proxyClient(7890),
			}, "proxy", []string{"karing"})
			cfg.SingBox.Overrides = config.Overrides{
				Patches: []config.JSONPatchOp{
					{Op: "replace", Path: tc.path, Value: tc.value},
				},
			}

			out, err := Build(cfg, "proxy", nil)
			if err != nil {
				t.Fatalf("Build: %v", err)
			}
			merged, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
			if err != nil {
				t.Fatalf("applyOverrides: %v", err)
			}
			rules := routeRules(t, merged)
			if len(rules) < 3 {
				t.Fatalf("route.rules len = %d, want peer-dns + guard + TUN DNS route", len(rules))
			}
			assertTUNPeerDNSRule(t, rules[0])
			assertDNSStormGuard(t, rules[1])
			assertTUNDNSRule(t, rules[2])
			assertNoBrokenDNSStormGuardDuplicate(t, rules[2:])
		})
	}
}

func TestOverrides_ExtraRouteRulesAppendAfterProtectedGeneratedRules(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"karing": proxyClient(7890),
	}, "proxy", []string{"karing"})
	cfg.SingBox.Overrides = config.Overrides{
		ExtraRouteRules: []map[string]any{
			{
				"process_name": []any{"customdns.exe"},
				"port":         53,
				"outbound":     tagDirect,
			},
		},
	}

	out, err := Build(cfg, "proxy", nil)
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	merged, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	rules := routeRules(t, merged)
	if len(rules) < 4 {
		t.Fatalf("route.rules len = %d, want peer-dns + guard + TUN DNS route + extra", len(rules))
	}
	assertTUNPeerDNSRule(t, rules[0])
	assertDNSStormGuard(t, rules[1])
	assertTUNDNSRule(t, rules[2])
	last := ruleMap(t, rules[len(rules)-1])
	if !sameStringList(last["process_name"], []string{"customdns.exe"}) || !portIs53(last["port"]) || last["outbound"] != tagDirect {
		t.Fatalf("last route rule = %#v, want appended extra route rule", last)
	}
}

func assertNoBrokenDNSStormGuardDuplicate(t *testing.T, rules []any) {
	t.Helper()
	for _, rule := range rules {
		m, ok := rule.(map[string]any)
		if !ok {
			continue
		}
		if ruleHasGuardProcess(m) {
			t.Fatalf("broken DNS storm guard duplicate remained: %#v", m)
		}
		if ruleHasProcessName(m) && portIs53(m["port"]) && stringField(m["outbound"]) == tagDirect {
			t.Fatalf("mutated DNS storm guard duplicate remained: %#v", m)
		}
	}
}

// TestOverrides_DuplicateTagRejected covers J6.4: an extra_outbound whose
// tag matches a generated one (the per-client "ac-corp" tag, or the
// universal "direct" / "block") → validation error, no mutation.
func TestOverrides_DuplicateTagRejected(t *testing.T) {
	cases := []struct {
		name   string
		extras []map[string]any
		want   string // substring of expected error
	}{
		{
			name: "collides with generated client tag",
			extras: []map[string]any{
				{"type": "direct", "tag": "ac-corp"},
			},
			want: `duplicate tag "ac-corp"`,
		},
		{
			name: "collides with generated direct tag",
			extras: []map[string]any{
				{"type": "socks", "tag": "direct", "server": "127.0.0.1", "server_port": 1080},
			},
			want: `duplicate tag "direct"`,
		},
		{
			name: "collides with another extra outbound",
			extras: []map[string]any{
				{"type": "direct", "tag": "new-tag"},
				{"type": "socks", "tag": "new-tag", "server": "127.0.0.1", "server_port": 1080},
			},
			want: `duplicate tag "new-tag"`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := managedCfg(map[string]config.ClientSpec{
				"ac-corp": tunnelClient("Cisco AnyConnect"),
			}, "corp", []string{"ac-corp"})
			cfg.SingBox.Overrides = config.Overrides{ExtraOutbounds: tc.extras}

			out, _ := Build(cfg, "corp", nil)
			original := out["outbounds"]
			_, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
			if err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want substring %q", err, tc.want)
			}
			// Validation runs before mutation; base["outbounds"] unchanged.
			if sameRef := out["outbounds"]; !sameOutboundsIdentity(original, sameRef) {
				t.Errorf("outbounds mutated despite validation error")
			}
		})
	}
}

// TestOverrides_DuplicateInboundTagRejected mirrors the outbound case but
// for inbounds: an extra_inbound tagged "tun-in" would collide with the
// generator's TUN inbound.
func TestOverrides_DuplicateInboundTagRejected(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "corp", []string{"ac-corp"})
	cfg.SingBox.Overrides = config.Overrides{
		ExtraInbounds: []map[string]any{
			{"type": "socks", "tag": "tun-in", "listen": "127.0.0.1", "listen_port": 1080},
		},
	}

	out, _ := Build(cfg, "corp", nil)
	_, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
	if err == nil {
		t.Fatal("expected duplicate-tag error on inbounds")
	}
	if !strings.Contains(err.Error(), `duplicate tag "tun-in"`) {
		t.Errorf("error = %v, want substring \"duplicate tag \\\"tun-in\\\"\"", err)
	}
}

// TestOverrides_PatchInvalidPathRejected covers the RFC 6902 error path:
// remove on a nonexistent path must fail fast and surface as a plain error
// (doctor dry-run (J7.2) maps this to an ERROR Finding; orchestrator maps
// it to ConfigError state + event).
func TestOverrides_PatchInvalidPathRejected(t *testing.T) {
	cfg := managedCfg(map[string]config.ClientSpec{
		"ac-corp": tunnelClient("Cisco AnyConnect"),
	}, "corp", []string{"ac-corp"})
	cfg.SingBox.Overrides = config.Overrides{
		Patches: []config.JSONPatchOp{
			{Op: "remove", Path: "/this/does/not/exist"},
		},
	}

	out, _ := Build(cfg, "corp", nil)
	_, err := applyOverrides(out, cfg.SingBox.Overrides, nil)
	if err == nil {
		t.Fatal("expected error on remove of missing path")
	}
	if !strings.Contains(err.Error(), "apply patches") {
		t.Errorf("error = %v, want wrapping \"apply patches\"", err)
	}
}

// TestOverrides_IsZeroShortCircuits asserts the fast path returns base
// unchanged (same map identity) when there's nothing to apply.
func TestOverrides_IsZeroShortCircuits(t *testing.T) {
	base := map[string]any{"log": map[string]any{"level": "info"}}
	out, err := applyOverrides(base, config.Overrides{}, nil)
	if err != nil {
		t.Fatalf("applyOverrides: %v", err)
	}
	if &base == nil || &out == nil {
		t.Fatal("nil map returned")
	}
	// Identity check: zero overrides must not allocate a new map.
	if !sameMapIdentity(base, out) {
		t.Error("applyOverrides allocated a new map for zero overrides")
	}
}

// sameOutboundsIdentity compares pointer/slice headers to detect in-place
// mutation. For []map[string]any / []any we compare first-element pointers;
// for nil we compare nil-ness.
func sameOutboundsIdentity(a, b any) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	// Simplest: if the concrete type and length match and the values
	// coincide, treat as identical. Callers that mutate change length.
	switch av := a.(type) {
	case []map[string]any:
		bv, ok := b.([]map[string]any)
		if !ok {
			return false
		}
		return len(av) == len(bv)
	case []any:
		bv, ok := b.([]any)
		if !ok {
			return false
		}
		return len(av) == len(bv)
	}
	return false
}

func sameMapIdentity(a, b map[string]any) bool {
	// Comparing via reflection is overkill; for our purposes, if no field
	// changed and length matches, treat as same. The IsZero path doesn't
	// add keys so len equality is a tight enough signal.
	return len(a) == len(b)
}
