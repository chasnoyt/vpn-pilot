package probe

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
)

func TestPredictPath_NilConfig(t *testing.T) {
	pred := PredictPath(nil, "", "example.com")
	if pred.Outbound != "direct" {
		t.Errorf("Outbound = %q, want direct", pred.Outbound)
	}
	if !strings.Contains(pred.Note, "config snapshot unavailable") {
		t.Errorf("Note = %q, want unavailable hint", pred.Note)
	}
	if pred.DNSRuleIdx != -1 || pred.RouteRuleIdx != -1 {
		t.Errorf("expected default indices, got DNS=%d Route=%d", pred.DNSRuleIdx, pred.RouteRuleIdx)
	}
}

func TestPredictPath_ManualMode(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeManual},
		Routing: config.Routing{Default: "via:corp"},
	}
	pred := PredictPath(cfg, "", "intranet.example")
	if !pred.ManualMode {
		t.Fatal("expected ManualMode")
	}
	if pred.Outbound != "manual" {
		t.Errorf("Outbound = %q, want manual", pred.Outbound)
	}
	if pred.RouteRuleIdx != -1 {
		t.Errorf("RouteRuleIdx = %d, want -1 (no rule walked in manual)", pred.RouteRuleIdx)
	}
}

func TestPredictPath_RouteRuleMatch(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"corp": {Type: config.TypeTunnel, Adapter: "Corp"},
		},
		Profiles:       map[string][]string{"office": {"corp"}},
		DefaultProfile: "office",
		Routing: config.Routing{
			Default: "direct",
			Rules: []config.RouteRule{
				{Match: config.RouteMatch{DomainSuffix: []string{".corp.example"}}, Outbound: "via:corp"},
			},
		},
	}
	pred := PredictPath(cfg, "office", "app.corp.example")
	if pred.RouteRuleIdx != 0 {
		t.Errorf("RouteRuleIdx = %d, want 0", pred.RouteRuleIdx)
	}
	if pred.Outbound != "via:corp" {
		t.Errorf("Outbound = %q, want via:corp", pred.Outbound)
	}
	if pred.Client != "corp" {
		t.Errorf("Client = %q, want corp", pred.Client)
	}
	if pred.ClientType != config.TypeTunnel {
		t.Errorf("ClientType = %q, want tunnel", pred.ClientType)
	}
	if pred.Adapter != "Corp" {
		t.Errorf("Adapter = %q, want Corp", pred.Adapter)
	}
	if !strings.Contains(pred.RouteDetail, "rule #1") {
		t.Errorf("RouteDetail = %q, want rule #1", pred.RouteDetail)
	}
}

func TestPredictPath_RoutingDefault(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Port: 7890},
		},
		Profiles:       map[string][]string{"home": {"karing"}},
		DefaultProfile: "home",
		Routing:        config.Routing{Default: "via:karing"},
	}
	pred := PredictPath(cfg, "", "github.com")
	if pred.Outbound != "via:karing" {
		t.Errorf("Outbound = %q, want via:karing", pred.Outbound)
	}
	if pred.ClientType != config.TypeProxy || pred.ClientPort != 7890 {
		t.Errorf("client surface = %+v, want proxy:7890", pred)
	}
	if !strings.Contains(pred.RouteDetail, "routing.default") {
		t.Errorf("RouteDetail = %q, want routing.default mention", pred.RouteDetail)
	}
}

func TestPredictPath_FallbackPrefersTunnel(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing":  {Type: config.TypeProxy, Port: 7890},
			"openvpn": {Type: config.TypeTunnel, Adapter: "OV"},
		},
		Profiles:       map[string][]string{"home": {"karing", "openvpn"}},
		DefaultProfile: "home",
	}
	pred := PredictPath(cfg, "", "example.com")
	if pred.Outbound != "via:openvpn" {
		t.Errorf("Outbound = %q, want via:openvpn (tunnel preferred)", pred.Outbound)
	}
	if !strings.Contains(pred.RouteDetail, "default fallback") {
		t.Errorf("RouteDetail = %q, want fallback mention", pred.RouteDetail)
	}
}

func TestPredictPath_BlockedHost(t *testing.T) {
	cfg := &config.Config{
		Routing: config.Routing{Rules: []config.RouteRule{{
			Match:    config.RouteMatch{DomainSuffix: []string{".blocked.example"}},
			Outbound: "block",
		}}},
	}
	pred := PredictPath(cfg, "", "x.blocked.example")
	if pred.Outbound != "block" {
		t.Errorf("Outbound = %q, want block", pred.Outbound)
	}
	if pred.Client != "" {
		t.Errorf("Client = %q, want empty for block", pred.Client)
	}
}

func TestPredictPath_DNSRuleMatch(t *testing.T) {
	cfg := &config.Config{
		DNS: config.DNS{
			Servers: []config.DNSServer{
				{Tag: "dns-default", Address: "1.1.1.1", Detour: "direct"},
				{Tag: "dns-cf", Address: "https://cloudflare-dns.com/dns-query", Detour: "via:karing"},
			},
			Rules: []config.DNSRule{
				{DomainSuffix: []string{".gstatic.com"}, Server: "dns-cf"},
			},
		},
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Port: 7890},
		},
		Profiles:       map[string][]string{"home": {"karing"}},
		DefaultProfile: "home",
	}
	pred := PredictPath(cfg, "", "www.gstatic.com")
	if pred.DNSRuleIdx != 0 {
		t.Errorf("DNSRuleIdx = %d, want 0", pred.DNSRuleIdx)
	}
	if pred.DNSServer != "dns-cf" {
		t.Errorf("DNSServer = %q, want dns-cf", pred.DNSServer)
	}
	if pred.DNSDetour != "via:karing" {
		t.Errorf("DNSDetour = %q, want via:karing", pred.DNSDetour)
	}
}

func TestPredictPath_DNSDefaultsToFirstServer(t *testing.T) {
	cfg := &config.Config{
		DNS: config.DNS{Servers: []config.DNSServer{
			{Tag: "dns-default", Address: "8.8.8.8", Detour: "direct"},
		}},
	}
	pred := PredictPath(cfg, "", "example.com")
	if pred.DNSRuleIdx != -1 {
		t.Errorf("DNSRuleIdx = %d, want -1", pred.DNSRuleIdx)
	}
	if pred.DNSServer != "dns-default" {
		t.Errorf("DNSServer = %q, want dns-default", pred.DNSServer)
	}
	if pred.DNSDetour != "direct" {
		t.Errorf("DNSDetour = %q, want direct", pred.DNSDetour)
	}
}

func TestPredictPath_MissingClient(t *testing.T) {
	cfg := &config.Config{
		Routing: config.Routing{Default: "via:ghost"},
	}
	pred := PredictPath(cfg, "", "example.com")
	if pred.Client != "ghost" {
		t.Errorf("Client = %q, want ghost", pred.Client)
	}
	if pred.ClientType != "" {
		t.Errorf("ClientType = %q, want empty for missing client", pred.ClientType)
	}
	if !strings.Contains(pred.Note, "missing from config") {
		t.Errorf("Note = %q, want missing-client note", pred.Note)
	}
}

func TestPredictPath_HostNormalisation(t *testing.T) {
	cfg := &config.Config{
		Routing: config.Routing{Rules: []config.RouteRule{{
			Match:    config.RouteMatch{DomainSuffix: []string{"github.com"}},
			Outbound: "via:karing",
		}}},
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Port: 7890},
		},
	}
	for _, in := range []string{"GitHub.com", " github.com.", "GITHUB.COM"} {
		pred := PredictPath(cfg, "", in)
		if pred.RouteRuleIdx != 0 {
			t.Errorf("input %q: RouteRuleIdx = %d, want 0", in, pred.RouteRuleIdx)
		}
		if pred.Host != "github.com" {
			t.Errorf("input %q: Host = %q, want canonical", in, pred.Host)
		}
	}
}

func TestHotPathHosts(t *testing.T) {
	got := HotPathHosts()
	if len(got) == 0 {
		t.Fatal("HotPathHosts returned empty")
	}
	seen := map[string]bool{}
	for _, h := range got {
		if seen[h] {
			t.Errorf("duplicate host %q", h)
		}
		seen[h] = true
		if h != strings.ToLower(strings.TrimSpace(h)) {
			t.Errorf("non-canonical host %q", h)
		}
	}
}
