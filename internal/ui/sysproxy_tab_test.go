package ui

import (
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

func sysProxyTestConfig() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			Overrides: config.Overrides{
				ExtraInbounds: []map[string]any{
					{"listen": "127.0.0.1", "listen_port": 18080, "tag": "http-bridge", "type": "http"},
					{"listen": "127.0.0.1", "listen_port": 1080, "type": "socks"},
					{"listen_port": 9, "type": "tun"}, // ignored: not a proxy inbound
				},
			},
		},
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Port: 3067},
		},
		Profiles:       map[string][]string{"p": {"karing"}},
		DefaultProfile: "p",
	}
}

func TestPilotInboundEndpoints(t *testing.T) {
	eps := pilotInboundEndpoints(sysProxyTestConfig())
	if len(eps) != 2 {
		t.Fatalf("want 2 proxy inbounds (http+socks, tun skipped), got %d: %+v", len(eps), eps)
	}
	// Slice order preserved.
	if eps[0].Address != "127.0.0.1:18080" || eps[0].Proto != "http" || !eps[0].SystemProxyOK {
		t.Errorf("first endpoint = %+v; want http 127.0.0.1:18080 SystemProxyOK", eps[0])
	}
	if eps[0].Tag != "http-bridge" {
		t.Errorf("tag = %q, want http-bridge", eps[0].Tag)
	}
	if eps[1].Address != "127.0.0.1:1080" || eps[1].Proto != "socks" || eps[1].SystemProxyOK {
		t.Errorf("second endpoint = %+v; want socks 127.0.0.1:1080 not SystemProxyOK", eps[1])
	}
	if pilotInboundEndpoints(nil) != nil {
		t.Errorf("nil cfg should yield nil endpoints")
	}
}

func TestPilotHTTPProxyTarget(t *testing.T) {
	target, ok := pilotHTTPProxyTarget(sysProxyTestConfig())
	if !ok || target != "127.0.0.1:18080" {
		t.Errorf("target = %q ok=%v; want 127.0.0.1:18080 true", target, ok)
	}
	// No http/mixed inbound -> no target.
	socksOnly := &config.Config{SingBox: config.SingBox{Overrides: config.Overrides{
		ExtraInbounds: []map[string]any{{"listen_port": 1080, "type": "socks"}},
	}}}
	if _, ok := pilotHTTPProxyTarget(socksOnly); ok {
		t.Errorf("socks-only config should have no http target")
	}
}

func TestPilotLocalProxyPorts_UnionsInboundAndClient(t *testing.T) {
	ports := pilotLocalProxyPorts(sysProxyTestConfig(), "p")
	for _, want := range []int{3067, 18080, 1080} {
		if !ports[want] {
			t.Errorf("port %d missing from union: %v", want, ports)
		}
	}
}

// TestDetectSysProxyBypass_PilotHTTPInboundIsClean pins the false-positive fix:
// a WinINET proxy pointed at the Pilot http inbound (127.0.0.1:18080) is sing-
// box, not a leak, so it must NOT be flagged.
func TestDetectSysProxyBypass_PilotHTTPInboundIsClean(t *testing.T) {
	cfg := sysProxyTestConfig()
	info := discover.SystemProxyInfo{
		WinHTTP:     discover.WinHTTPProxy{Direct: true},
		WinINETUser: discover.WinINETProxy{Enable: true, Server: "127.0.0.1:18080"},
	}
	if got := detectSysProxyBypass(cfg, "p", info); len(got) != 0 {
		t.Errorf("WinINET pointed at Pilot http inbound :18080 should be clean, got %+v", got)
	}

	// Control: a non-Pilot port is still flagged.
	info.WinINETUser.Server = "127.0.0.1:9999"
	if got := detectSysProxyBypass(cfg, "p", info); len(got) == 0 {
		t.Errorf("WinINET pointed at non-Pilot :9999 should be flagged")
	}
}

func TestRawMapInt(t *testing.T) {
	cases := []struct {
		v    any
		want int
	}{
		{18080, 18080},
		{int64(18080), 18080},
		{float64(18080), 18080},
		{"18080", 18080},
		{"  18080 ", 18080},
		{"nope", 0},
		{nil, 0},
		{true, 0},
	}
	for _, tc := range cases {
		if got := rawMapInt(map[string]any{"k": tc.v}, "k"); got != tc.want {
			t.Errorf("rawMapInt(%v) = %d, want %d", tc.v, got, tc.want)
		}
	}
}
