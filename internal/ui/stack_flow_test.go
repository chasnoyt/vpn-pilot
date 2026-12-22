package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/probe"
)

func newStackFlowModel(cfg *config.Config) model {
	return model{
		cfg:            cfg,
		activeProfile:  cfg.DefaultProfile,
		transparencyAt: time.Now(),
		sysProxy: discover.SystemProxyInfo{
			WinHTTP: discover.WinHTTPProxy{Direct: true},
		},
	}
}

func defaultStackFlowConfig() *config.Config {
	return &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Port: 7890},
		},
		Profiles:       map[string][]string{"home": {"karing"}},
		DefaultProfile: "home",
		Routing:        config.Routing{Default: "via:karing"},
		DNS: config.DNS{
			Servers: []config.DNSServer{
				{Tag: "dns-cf", Address: "https://1.1.1.1/dns-query", Detour: "via:karing"},
			},
		},
	}
}

func TestRenderStackFlow_Wide_HasAllHotHosts(t *testing.T) {
	m := newStackFlowModel(defaultStackFlowConfig())
	got := m.renderStackFlow(120)
	for _, h := range probe.HotPathHosts() {
		if !strings.Contains(got, h) {
			t.Errorf("wide layout missing host %q in:\n%s", h, got)
		}
	}
	if !strings.Contains(got, "HOST") || !strings.Contains(got, "DNS") || !strings.Contains(got, "ROUTE") {
		t.Errorf("wide layout missing column header: %s", got)
	}
	if !strings.Contains(got, "127.0.0.1:7890") {
		t.Errorf("expected proxy port in OUT cell: %s", got)
	}
}

func TestRenderStackFlow_Compact_PerHostStanza(t *testing.T) {
	m := newStackFlowModel(defaultStackFlowConfig())
	got := m.renderStackFlow(80)
	if !strings.Contains(got, "Route:") {
		t.Errorf("compact stanza missing Route: line:\n%s", got)
	}
	if strings.Contains(got, "HOST  ") {
		t.Errorf("compact layout should not show wide table header: %s", got)
	}
}

func TestRenderStackFlow_ManualMode(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeManual},
	}
	m := newStackFlowModel(cfg)
	got := m.renderStackFlow(120)
	if !strings.Contains(got, "manual config mode") {
		t.Errorf("manual mode panel should announce manual mode: %s", got)
	}
	for _, h := range probe.HotPathHosts() {
		if strings.Contains(got, h) {
			t.Errorf("manual mode panel should not draw hot paths, got %q in: %s", h, got)
		}
	}
}

func TestRenderStackFlow_NoConfig(t *testing.T) {
	m := model{}
	got := m.renderStackFlow(120)
	if !strings.Contains(got, "Configuration not loaded") {
		t.Errorf("nil config panel should announce missing config: %s", got)
	}
}

func TestStackFlowHosts_AddsCorporateSuffix(t *testing.T) {
	cfg := defaultStackFlowConfig()
	cfg.Routing.Rules = []config.RouteRule{{
		Match:    config.RouteMatch{DomainSuffix: []string{".intra.acme"}},
		Outbound: "via:karing",
	}}
	hosts := stackFlowHosts(cfg)
	found := false
	for _, h := range hosts {
		if h == "intra.acme" {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected corporate suffix in hosts list: %v", hosts)
	}
}

func TestStackFlowHosts_SkipsRedundantSuffix(t *testing.T) {
	cfg := defaultStackFlowConfig()
	cfg.Routing.Rules = []config.RouteRule{{
		Match:    config.RouteMatch{DomainSuffix: []string{".gstatic.com"}},
		Outbound: "via:karing",
	}}
	hosts := stackFlowHosts(cfg)
	count := 0
	for _, h := range hosts {
		if strings.Contains(h, "gstatic") {
			count++
		}
	}
	if count != 1 {
		t.Errorf("redundant suffix should be skipped, got hosts %v", hosts)
	}
}

func TestStackFlowHosts_StopsAtTwoCorporate(t *testing.T) {
	cfg := defaultStackFlowConfig()
	cfg.Routing.Rules = []config.RouteRule{
		{Match: config.RouteMatch{DomainSuffix: []string{".one.acme"}}, Outbound: "via:karing"},
		{Match: config.RouteMatch{DomainSuffix: []string{".two.acme"}}, Outbound: "via:karing"},
		{Match: config.RouteMatch{DomainSuffix: []string{".three.acme"}}, Outbound: "via:karing"},
		{Match: config.RouteMatch{DomainSuffix: []string{".four.acme"}}, Outbound: "via:karing"},
	}
	hosts := stackFlowHosts(cfg)
	added := 0
	for _, h := range hosts {
		if strings.HasSuffix(h, ".acme") {
			added++
		}
	}
	if added != 2 {
		t.Errorf("expected 2 corporate hosts, got %d (%v)", added, hosts)
	}
}

func TestStackFlowDNSCell_DefaultMarker(t *testing.T) {
	pred := probe.PredictedPath{DNSRuleIdx: -1, DNSServer: "dns-default", DNSDetour: "direct"}
	got := stackFlowDNSCell(pred)
	if !strings.Contains(got, "default") || !strings.Contains(got, "dns-default") || !strings.Contains(got, "direct") {
		t.Errorf("default DNS cell = %q", got)
	}
}

func TestStackFlowRouteCell_BlockHighlights(t *testing.T) {
	pred := probe.PredictedPath{Outbound: "block", RouteRuleIdx: 0,
		RouteRule: config.RouteRule{Match: config.RouteMatch{DomainSuffix: []string{".x.example"}}}}
	got := stackFlowRouteCell(pred)
	if !strings.Contains(got, "BLOCK") {
		t.Errorf("blocked route should announce BLOCK, got %q", got)
	}
}

func TestStackFlowOutCell_ProxyTunnelDirect(t *testing.T) {
	cases := []struct {
		name string
		p    probe.PredictedPath
		want string
	}{
		{"proxy", probe.PredictedPath{Outbound: "via:karing", Client: "karing", ClientType: config.TypeProxy, ClientPort: 7890}, "proxy 127.0.0.1:7890"},
		{"tunnel", probe.PredictedPath{Outbound: "via:corp", Client: "corp", ClientType: config.TypeTunnel, Adapter: "Corp"}, `tunnel "Corp"`},
		{"direct", probe.PredictedPath{Outbound: "direct"}, "direct"},
		{"block", probe.PredictedPath{Outbound: "block"}, "blocked"},
	}
	for _, c := range cases {
		got := stackFlowOutCell(c.p)
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: stackFlowOutCell = %q, want substring %q", c.name, got, c.want)
		}
	}
}

func TestStackFlowHostsOverrideNote(t *testing.T) {
	entries := []discover.HostsEntry{
		{IP: "10.0.0.5", Hostnames: []string{"github.com", "www.github.com"}},
	}
	if got := stackFlowHostsOverrideNote("github.com", entries); !strings.Contains(got, "10.0.0.5") {
		t.Errorf("expected override note, got %q", got)
	}
	if got := stackFlowHostsOverrideNote("yandex.ru", entries); got != "" {
		t.Errorf("non-overridden host should produce no note, got %q", got)
	}
}

func TestStackFlowSummaryLine_BypassWarn(t *testing.T) {
	cfg := defaultStackFlowConfig()
	m := newStackFlowModel(cfg)
	m.sysProxy.WinINETUser = discover.WinINETProxy{Enable: true, Server: "10.0.0.1:8080"}
	got := stackFlowSummaryLine(m, 120)
	if !strings.Contains(got, "bypass") {
		t.Errorf("bypass summary missing: %q", got)
	}
}
