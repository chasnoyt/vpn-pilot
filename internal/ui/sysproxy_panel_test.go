package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

func TestRenderSysProxyPanelKeepsLayerNamesVisible(t *testing.T) {
	m := model{
		cfg: &config.Config{
			DefaultProfile: "home",
			Profiles:       map[string][]string{"home": {"edge"}},
			Clients:        map[string]config.ClientSpec{"edge": {Type: config.TypeProxy, Port: 10808}},
		},
		transparencyAt: time.Now(),
	}
	m.sysProxy.WinHTTP.Direct = true
	m.sysProxy.WinINETUser = discover.WinINETProxy{Enable: true, Server: "127.0.0.1:10808"}
	m.sysProxy.WinINETMachine = discover.WinINETProxy{Enable: true, Server: "machine-proxy.example:8080"}
	m.sysProxy.EnvProxy.HTTPProxy = "env-proxy.example:3128"

	for _, width := range []int{60, 79, 80, 93, 94, 116} {
		got := ansi.Strip(m.renderSysProxyPanel(width))
		for _, want := range []string{
			"WinHTTP", "WinINET (user)", "WinINET (HKLM)", "ENV HTTP(S)_PROXY",
			":10808", "Pilot (edge)", "bypass — not Pilot",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("width %d: missing %q in:\n%s", width, want, got)
			}
		}
		for _, line := range strings.Split(got, "\n") {
			if cells := ansi.StringWidth(line); cells > width {
				t.Errorf("width %d: line occupies %d cells: %q", width, cells, line)
			}
		}
	}
}

func TestSplitProxyServer(t *testing.T) {
	cases := map[string]struct {
		in       string
		wantHost string
		wantPort int
		wantOK   bool
	}{
		"empty":         {"", "", 0, false},
		"hostport":      {"127.0.0.1:7890", "127.0.0.1", 7890, true},
		"url":           {"http://proxy:8080", "proxy", 8080, true},
		"url with path": {"http://proxy:8080/", "proxy", 8080, true},
		"per-protocol":  {"http=proxy:80;https=proxy-ssl:443", "proxy", 80, true},
		"no port":       {"justhost", "", 0, false},
		"bad port":      {"host:abc", "", 0, false},
	}
	for name, tc := range cases {
		host, port, ok := splitProxyServer(tc.in)
		if ok != tc.wantOK || host != tc.wantHost || port != tc.wantPort {
			t.Errorf("%s: %q → host=%q port=%d ok=%v ; want host=%q port=%d ok=%v",
				name, tc.in, host, port, ok, tc.wantHost, tc.wantPort, tc.wantOK)
		}
	}
}

func TestProxyServerMatchesLocal(t *testing.T) {
	ports := map[int]bool{7890: true, 1080: true}
	if !proxyServerMatchesLocal("127.0.0.1:7890", ports) {
		t.Errorf("local match failed")
	}
	if !proxyServerMatchesLocal("localhost:1080", ports) {
		t.Errorf("localhost match failed")
	}
	if proxyServerMatchesLocal("10.1.1.5:7890", ports) {
		t.Errorf("non-local should not match")
	}
	if proxyServerMatchesLocal("127.0.0.1:9999", ports) {
		t.Errorf("port mismatch should not match")
	}
}

func TestIsLocalHost(t *testing.T) {
	for _, h := range []string{"127.0.0.1", "::1", "localhost", "LocalHost"} {
		if !isLocalHost(h) {
			t.Errorf("%q should be local", h)
		}
	}
	for _, h := range []string{"example.com", "10.0.0.1"} {
		if isLocalHost(h) {
			t.Errorf("%q should not be local", h)
		}
	}
}

func TestLocalProxyPortsForProfile(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing":   {Type: config.TypeProxy, Port: 7890},
			"v2rayn":   {Type: config.TypeProxy, Port: 10808},
			"openvpn":  {Type: config.TypeTunnel, Adapter: "OV"},
			"disabled": {Type: config.TypeProxy, Port: 0},
		},
		Profiles: map[string][]string{
			"home": {"karing", "openvpn"},
			"corp": {"v2rayn"},
		},
		DefaultProfile: "home",
	}
	got := localProxyPortsForProfile(cfg, "home")
	if !got[7890] || got[10808] || got[0] {
		t.Errorf("home ports: %v", got)
	}
	got = localProxyPortsForProfile(cfg, "")
	if !got[7890] {
		t.Errorf("empty profile should fall back to default: %v", got)
	}
	got = localProxyPortsForProfile(cfg, "corp")
	if !got[10808] || got[7890] {
		t.Errorf("corp ports: %v", got)
	}
	got = localProxyPortsForProfile(nil, "x")
	if len(got) != 0 {
		t.Errorf("nil cfg should yield empty: %v", got)
	}
}

func TestDetectSysProxyBypass_AllClean(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Port: 7890},
		},
		Profiles:       map[string][]string{"p": {"karing"}},
		DefaultProfile: "p",
	}
	info := discover.SystemProxyInfo{
		WinHTTP: discover.WinHTTPProxy{Direct: true},
	}
	if got := detectSysProxyBypass(cfg, "p", info); len(got) != 0 {
		t.Errorf("clean state should produce no findings, got %+v", got)
	}
}

func TestDetectSysProxyBypass_WinINETLeak(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Port: 7890},
		},
		Profiles:       map[string][]string{"p": {"karing"}},
		DefaultProfile: "p",
	}
	info := discover.SystemProxyInfo{
		WinHTTP:     discover.WinHTTPProxy{Direct: true},
		WinINETUser: discover.WinINETProxy{Enable: true, Server: "10.0.0.1:8080"},
	}
	got := detectSysProxyBypass(cfg, "p", info)
	if len(got) == 0 {
		t.Fatal("expected WinINET leak finding")
	}
	if !strings.Contains(got[0].message, "WinINET") {
		t.Errorf("first finding source should be WinINET, got %+v", got[0])
	}
}

func TestDetectSysProxyBypass_LocalSocksIsClean(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Port: 7890},
		},
		Profiles:       map[string][]string{"p": {"karing"}},
		DefaultProfile: "p",
	}
	info := discover.SystemProxyInfo{
		WinHTTP:     discover.WinHTTPProxy{Direct: true},
		WinINETUser: discover.WinINETProxy{Enable: true, Server: "127.0.0.1:7890"},
	}
	if got := detectSysProxyBypass(cfg, "p", info); len(got) != 0 {
		t.Errorf("local SOCKS pointing at karing should be clean, got %+v", got)
	}
}

func TestDetectSysProxyBypass_PACFlagged(t *testing.T) {
	cfg := &config.Config{}
	info := discover.SystemProxyInfo{
		WinHTTP:     discover.WinHTTPProxy{Direct: true},
		WinINETUser: discover.WinINETProxy{AutoConfigURL: "http://wpad.example/proxy.pac"},
	}
	got := detectSysProxyBypass(cfg, "", info)
	if len(got) != 1 {
		t.Fatalf("PAC URL should produce one finding, got %+v", got)
	}
	if !strings.Contains(got[0].message, "PAC") {
		t.Errorf("finding should mention PAC, got %q", got[0].message)
	}
}

func TestDetectSysProxyBypass_EnvLeak(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Port: 7890},
		},
		Profiles:       map[string][]string{"p": {"karing"}},
		DefaultProfile: "p",
	}
	info := discover.SystemProxyInfo{
		WinHTTP:  discover.WinHTTPProxy{Direct: true},
		EnvProxy: discover.EnvProxy{HTTPSProxy: "http://corp:3128"},
	}
	got := detectSysProxyBypass(cfg, "p", info)
	if len(got) == 0 {
		t.Fatal("expected env leak finding")
	}
	if !strings.Contains(got[0].message, "HTTP(S)_PROXY") {
		t.Errorf("env finding should mention HTTP(S)_PROXY: %q", got[0].message)
	}
}
