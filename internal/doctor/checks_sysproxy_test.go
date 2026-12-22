package doctor

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

// karingOverride is the list Karing writes on this box (2026-09-03) plus the
// guard's two domains; the Cisco gateway IP is absent — the incident.
const karingOverride = "<-loopback>;localhost;*.local;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*;*.corp-x.example;*.corp-y.example;<local>"

func sysProxyConfig(excludes ...string) *config.Config {
	cfg := &config.Config{}
	cfg.SingBox.TUNRouteExcludeAddress = excludes
	return cfg
}

func sysProxySystem(p discover.WinINETProxy, ok bool) System {
	return System{WinINETProxy: func() (discover.WinINETProxy, bool) { return p, ok }}
}

func TestCheckSystemProxyBypass_GatewayMissingWarns(t *testing.T) {
	cfg := sysProxyConfig("203.0.113.89/32", "192.168.7.0/24")
	p := discover.WinINETProxy{Enable: true, Server: "127.0.0.1:3067", Override: karingOverride}
	got := checkSystemProxyBypass(cfg, sysProxySystem(p, true))
	if len(got) != 1 || got[0].Level != LevelWarn || got[0].Field != "proxy.bypass" {
		t.Fatalf("want one WARN proxy.bypass finding, got %+v", got)
	}
	f := got[0]
	if !strings.Contains(f.Message, "203.0.113.89") || !strings.Contains(f.Message, "127.0.0.1:3067") {
		t.Fatalf("message must name the missing endpoint and the proxy: %q", f.Message)
	}
	if strings.Contains(f.Message, "192.168.7") {
		t.Fatalf("192.168.7.0/24 is covered by Karing's 192.168.* and must not be reported: %q", f.Message)
	}
	if !strings.Contains(f.Suggestion, "203.0.113.89") || !strings.Contains(f.Suggestion, "proxyguard") {
		t.Fatalf("suggestion must give the entry and point at the guard: %q", f.Suggestion)
	}
}

func TestCheckSystemProxyBypass_CoveredIsSilent(t *testing.T) {
	cfg := sysProxyConfig("203.0.113.89/32")
	for _, override := range []string{karingOverride + ";203.0.113.89", "203.0.113.*", "*.corp-x.example;203.0.113.89;<local>"} {
		p := discover.WinINETProxy{Enable: true, Server: "127.0.0.1:3067", Override: override}
		if got := checkSystemProxyBypass(cfg, sysProxySystem(p, true)); len(got) != 0 {
			t.Fatalf("override %q covers the gateway, want silence, got %+v", override, got)
		}
	}
}

func TestCheckSystemProxyBypass_SilentWithoutLoopbackProxy(t *testing.T) {
	cfg := sysProxyConfig("203.0.113.89/32")
	cases := map[string]discover.WinINETProxy{
		"proxy disabled": {Enable: false, Server: "127.0.0.1:3067", Override: karingOverride},
		"external proxy": {Enable: true, Server: "192.168.1.1:3128", Override: karingOverride},
		"empty server":   {Enable: true, Server: "", Override: karingOverride},
	}
	for name, p := range cases {
		if got := checkSystemProxyBypass(cfg, sysProxySystem(p, true)); len(got) != 0 {
			t.Fatalf("%s: want silence, got %+v", name, got)
		}
	}
}

func TestCheckSystemProxyBypass_SilentWhenNothingToBypassOrUnreadable(t *testing.T) {
	p := discover.WinINETProxy{Enable: true, Server: "127.0.0.1:3067", Override: karingOverride}
	if got := checkSystemProxyBypass(sysProxyConfig(), sysProxySystem(p, true)); len(got) != 0 {
		t.Fatalf("no exclude list: want silence, got %+v", got)
	}
	if got := checkSystemProxyBypass(sysProxyConfig("203.0.113.89/32"), sysProxySystem(p, false)); len(got) != 0 {
		t.Fatalf("unreadable proxy state: want silence, got %+v", got)
	}
	if got := checkSystemProxyBypass(sysProxyConfig("203.0.113.89/32"), System{}); len(got) != 0 {
		t.Fatalf("unwired seam: want silence, got %+v", got)
	}
	if got := checkSystemProxyBypass(sysProxyConfig("2001:db8::/32", "172.20.0.0/14"), sysProxySystem(p, true)); len(got) != 0 {
		t.Fatalf("inexpressible excludes must not be reported: %+v", got)
	}
}
