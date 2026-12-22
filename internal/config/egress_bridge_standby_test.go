package config

import (
	"strings"
	"testing"
	"time"
)

func standbyYAML(t *testing.T, standby string) (*Config, error) {
	t.Helper()
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+execPath(t)+`"
  config_mode: auto
egress_bridge:
  enabled: true
  listen: 127.0.0.1:18080
  upstream: 127.0.0.1:18083
`+standby))
	return cfg, err
}

func TestLoad_StandbyDefaultsAndDisabled(t *testing.T) {
	cfg, err := standbyYAML(t, "")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.EgressBridge.Standby.IsEnabled() {
		t.Fatal("standby front must be off unless an address is configured")
	}

	cfg, err = standbyYAML(t, "  standby:\n    listen: 127.0.0.1:18082\n    owner_beacon: 127.0.0.1:18081\n")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	sb := cfg.EgressBridge.Standby
	if !sb.IsEnabled() {
		t.Fatal("standby front should be enabled")
	}
	if sb.ProbeInterval != DefaultStandbyProbeInterval || sb.HandbackAfter != DefaultStandbyHandbackAfter {
		t.Fatalf("defaults not applied: interval=%v handback=%d", sb.ProbeInterval, sb.HandbackAfter)
	}
	if sb.ProbeInterval != time.Second {
		t.Fatalf("probe interval = %v, want 1s (the takeover budget)", sb.ProbeInterval)
	}
}

// A standby address equal to the upstream is a front that proxies to itself:
// an infinite loop that looks like a hang at runtime. Equal to the primary
// listener, it could never bind. Both are rejected at load, not documented.
func TestLoad_StandbyRejectsSelfReferencingAddresses(t *testing.T) {
	cases := map[string]string{
		"upstream": "  standby:\n    listen: 127.0.0.1:18083\n",
		"listen":   "  standby:\n    listen: 127.0.0.1:18080\n",
	}
	for name, standby := range cases {
		if _, err := standbyYAML(t, standby); err == nil || !strings.Contains(err.Error(), "egress_bridge.standby.listen") {
			t.Errorf("%s collision: err = %v, want a standby.listen validation error", name, err)
		}
	}
}

func TestLoad_StandbyRejectsBeaconEqualToItsOwnAddress(t *testing.T) {
	_, err := standbyYAML(t, "  standby:\n    listen: 127.0.0.1:18082\n    owner_beacon: 127.0.0.1:18082\n")
	if err == nil || !strings.Contains(err.Error(), "owner_beacon") {
		t.Fatalf("err = %v, want an owner_beacon validation error", err)
	}
}

func TestLoad_StandbyRejectsMalformedAddress(t *testing.T) {
	_, err := standbyYAML(t, "  standby:\n    listen: 18082\n")
	if err == nil || !strings.Contains(err.Error(), "host:port") {
		t.Fatalf("err = %v, want a host:port validation error", err)
	}
}

// B120.b: a bridge that is reachable from outside the host is an
// unauthenticated CONNECT proxy into every underlay this machine holds, so the
// peer scope is mandatory before such a listener may serve.

// bridgeYAML loads a config whose egress_bridge block is spelled by the caller.
func bridgeYAML(t *testing.T, bridge string) (*Config, error) {
	t.Helper()
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+execPath(t)+`"
  config_mode: auto
egress_bridge:
`+bridge))
	return cfg, err
}

func TestLoad_NonLoopbackBridgeListenRequiresAllowFrom(t *testing.T) {
	_, err := bridgeYAML(t, `  enabled: true
  listen: 0.0.0.0:18080
  upstream: 127.0.0.1:18083
`)
	if err == nil {
		t.Fatal("Load accepted a wildcard bridge listener with no allow_from")
	}
	if !strings.Contains(err.Error(), "egress_bridge.allow_from") {
		t.Fatalf("error = %v, want it to name egress_bridge.allow_from", err)
	}
}

func TestLoad_NonLoopbackBridgeListenAcceptedWithScope(t *testing.T) {
	cfg, err := bridgeYAML(t, `  enabled: true
  listen: 0.0.0.0:18080
  upstream: 127.0.0.1:18083
  allow_from: ["172.24.160.0/20"]
`)
	if err != nil {
		t.Fatalf("Load rejected a scoped non-loopback listener: %v", err)
	}
	if len(cfg.EgressBridge.AllowFrom) != 1 {
		t.Fatalf("allow_from = %v, want the configured scope to survive load", cfg.EgressBridge.AllowFrom)
	}
}

func TestLoad_LoopbackBridgeNeedsNoScope(t *testing.T) {
	if _, err := bridgeYAML(t, `  enabled: true
  listen: 127.0.0.1:18080
  upstream: 127.0.0.1:18083
`); err != nil {
		t.Fatalf("Load rejected today's loopback shape: %v", err)
	}
}

func TestLoad_StandbyFrontIsScopedToo(t *testing.T) {
	_, err := bridgeYAML(t, `  enabled: true
  listen: 127.0.0.1:18080
  upstream: 127.0.0.1:18083
  standby:
    listen: 0.0.0.0:18082
`)
	if err == nil || !strings.Contains(err.Error(), "egress_bridge.allow_from") {
		t.Fatalf("error = %v, want the standby listener to demand a scope as well", err)
	}
}

func TestLoad_AllowFromEntriesMustBeCIDRs(t *testing.T) {
	_, err := bridgeYAML(t, `  enabled: true
  listen: 127.0.0.1:18080
  upstream: 127.0.0.1:18083
  allow_from: ["172.24.160.9"]
`)
	if err == nil || !strings.Contains(err.Error(), "allow_from[0]") {
		t.Fatalf("error = %v, want allow_from[0] rejected as not-a-CIDR", err)
	}
}

func TestIsLoopbackListen(t *testing.T) {
	cases := map[string]bool{
		"127.0.0.1:18080":   true,
		"127.0.0.53:18080":  true,
		"[::1]:18080":       true,
		"localhost:18080":   true,
		"0.0.0.0:18080":     false,
		"[::]:18080":        false,
		":18080":            false,
		"192.168.1.5:18080": false,
		"not-host-port":     false,
	}
	for addr, want := range cases {
		if got := IsLoopbackListen(addr); got != want {
			t.Errorf("IsLoopbackListen(%q) = %v, want %v", addr, got, want)
		}
	}
}
