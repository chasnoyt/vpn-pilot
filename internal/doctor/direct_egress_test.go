package doctor

import (
	"context"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/egress"
)

func directCfg(clientType string) *config.Config {
	cfg := &config.Config{
		Clients:        map[string]config.ClientSpec{"c1": {Type: clientType}},
		Profiles:       map[string][]string{"main": {"c1"}},
		DefaultProfile: "main",
	}
	cfg.Egress.Direct = config.EgressDirect{
		Enabled: true,
		Host:    "canary.example:443",
		Timeout: 2 * time.Second,
	}
	return cfg
}

func stubProbe(res egress.DirectResult) System {
	return System{
		DirectProbe: func(ctx context.Context, host string, timeout time.Duration) egress.DirectResult {
			res.Host = host
			return res
		},
	}
}

func TestCheckDirectEgress_Disabled(t *testing.T) {
	cfg := directCfg(config.TypeTunnel)
	cfg.Egress.Direct.Enabled = false
	if got := checkDirectEgress(cfg, stubProbe(egress.DirectResult{}), "main"); got != nil {
		t.Fatalf("disabled: want nil, got %+v", got)
	}
	// nil DirectProbe (tests without wiring) must skip too.
	cfg.Egress.Direct.Enabled = true
	if got := checkDirectEgress(cfg, System{}, "main"); got != nil {
		t.Fatalf("nil probe: want nil, got %+v", got)
	}
}

func TestCheckDirectEgress_Alive(t *testing.T) {
	got := checkDirectEgress(directCfg(config.TypeTunnel),
		stubProbe(egress.DirectResult{DNSOK: true, TCPOK: true}), "main")
	if len(got) != 1 || got[0].Level != LevelInfo || got[0].Field != "egress.direct" {
		t.Fatalf("alive: want one INFO egress.direct finding, got %+v", got)
	}
	if !strings.Contains(got[0].Message, "apps that ignore proxy settings have internet") {
		t.Fatalf("alive message: %q", got[0].Message)
	}
	// B123: alive must not claim the underlay/ISP is proven fine — with the
	// pilot TUN up the packets may never have touched the raw link.
	if strings.Contains(got[0].Message, "underlay") {
		t.Fatalf("alive message still attributes to the underlay: %q", got[0].Message)
	}
}

func TestCheckDirectEgress_DeadTunnelProfile(t *testing.T) {
	got := checkDirectEgress(directCfg(config.TypeTunnel),
		stubProbe(egress.DirectResult{DNSOK: false, Cause: egress.DirectCauseDNSTimeout, Err: "i/o timeout"}), "main")
	if len(got) != 1 || got[0].Level != LevelWarn {
		t.Fatalf("dead: want one WARN, got %+v", got)
	}
	f := got[0]
	if !strings.Contains(f.Message, "DNS resolve") || !strings.Contains(f.Message, string(egress.DirectCauseDNSTimeout)) {
		t.Fatalf("message must name stage+cause: %q", f.Message)
	}
	if !strings.Contains(f.Suggestion, "rides on this same path") {
		t.Fatalf("tunnel profile must get the shared-path suggestion: %q", f.Suggestion)
	}
	if !strings.Contains(f.Suggestion, "physical link/ISP") {
		t.Fatalf("with no pilot TUN up, the ISP attribution is fair game: %q", f.Suggestion)
	}
}

// B123: with the pilot's own TUN up, the plain dial is captured by the TUN
// like any proxy-ignorant app — a dead canary then points INTO the pilot
// (B133-class failure), and blaming the physical link/ISP would send the user
// to the wrong box entirely.
func TestCheckDirectEgress_DeadUnderPilotTUNBlamesPilotNotISP(t *testing.T) {
	cfg := directCfg(config.TypeTunnel)
	cfg.SingBox.TUNInterface = "singbox-master-tun"
	sys := stubProbe(egress.DirectResult{DNSOK: true, TCPOK: false, Cause: egress.DirectCauseTCPTimeout})
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{{Name: "singbox-master-tun", Up: true}}
	}
	got := checkDirectEgress(cfg, sys, "main")
	if len(got) != 1 || got[0].Level != LevelWarn {
		t.Fatalf("dead under TUN: want one WARN, got %+v", got)
	}
	f := got[0]
	if strings.Contains(f.Suggestion, "ISP") && !strings.Contains(f.Suggestion, "not the physical link") {
		t.Fatalf("suggestion blames the ISP while the pilot TUN owned the dial: %q", f.Suggestion)
	}
	if !strings.Contains(f.Suggestion, "tun.tcp") {
		t.Fatalf("suggestion must point at the TUN TCP-plane finding: %q", f.Suggestion)
	}
}

func TestCheckDirectEgress_DeadProxyOnlyProfile(t *testing.T) {
	got := checkDirectEgress(directCfg("proxy"),
		stubProbe(egress.DirectResult{DNSOK: true, TCPOK: false, Cause: egress.DirectCauseTCPRefused}), "main")
	if len(got) != 1 || got[0].Level != LevelWarn {
		t.Fatalf("dead: want one WARN, got %+v", got)
	}
	f := got[0]
	if !strings.Contains(f.Message, "TCP connect") {
		t.Fatalf("message must name the TCP stage: %q", f.Message)
	}
	if !strings.Contains(f.Suggestion, "ignore the proxy settings") {
		t.Fatalf("proxy-only profile must warn about bypassing apps: %q", f.Suggestion)
	}
}

func TestCheckDirectEgress_NeverError(t *testing.T) {
	// Whatever the probe says, the check must stay observation-only (≤ WARN):
	// a flaky ISP must not abort pre-flight.
	for _, res := range []egress.DirectResult{
		{},
		{DNSOK: true, Cause: egress.DirectCauseTCPError, Err: "boom"},
	} {
		for _, f := range checkDirectEgress(directCfg(config.TypeTunnel), stubProbe(res), "main") {
			if f.Level >= LevelError {
				t.Fatalf("direct egress must never be LevelError, got %+v", f)
			}
		}
	}
}
