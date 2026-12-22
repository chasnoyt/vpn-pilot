package probe

import (
	"context"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

func TestTraceURL_BlockPolicyStopsBeforeNetwork(t *testing.T) {
	cfg := &config.Config{
		Routing: config.Routing{
			Rules: []config.RouteRule{{
				Match:    config.RouteMatch{DomainSuffix: []string{".blocked.example"}},
				Outbound: "block",
			}},
		},
		Probes: config.Probes{Timeout: time.Millisecond},
	}

	got := TraceURL(context.Background(), cfg, "", "blocked.example")
	if got.Outbound != "block" {
		t.Fatalf("Outbound = %q, want block", got.Outbound)
	}
	if len(got.Steps) != 3 {
		t.Fatalf("steps len = %d, want parse/policy/network", len(got.Steps))
	}
	if got.Steps[2].Status != events.TraceStepSkipped || !strings.Contains(got.Steps[2].Detail, "blocked") {
		t.Fatalf("network step = %+v, want skipped blocked", got.Steps[2])
	}
}

func TestTraceURL_ExplainsInactiveClientWithoutNetwork(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"corp": {Type: config.TypeTunnel, Adapter: "Corp"},
		},
		Profiles:       map[string][]string{"home": {}},
		DefaultProfile: "home",
		Routing: config.Routing{
			Default: "via:corp",
		},
		Probes: config.Probes{Timeout: time.Millisecond},
	}

	got := TraceURL(context.Background(), cfg, "home", "https://intranet.example")
	if got.Client != "corp" {
		t.Fatalf("Client = %q, want corp", got.Client)
	}
	if len(got.Steps) < 4 {
		t.Fatalf("steps = %+v, want inactive client explanation", got.Steps)
	}
	if got.Steps[2].Status != events.TraceStepError || !strings.Contains(got.Steps[2].Detail, "not in active profile") {
		t.Fatalf("client step = %+v, want inactive profile error", got.Steps[2])
	}
	if got.Steps[3].Status != events.TraceStepSkipped {
		t.Fatalf("request step = %+v, want skipped", got.Steps[3])
	}
}

func TestExplainRoute_PrefersFirstMatchingRule(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"corp": {Type: config.TypeTunnel, Adapter: "Corp"},
		},
		Profiles:       map[string][]string{"office": {"corp"}},
		DefaultProfile: "office",
		Routing: config.Routing{
			Default: "direct",
			Rules: []config.RouteRule{{
				Match:    config.RouteMatch{DomainSuffix: []string{".corp.example"}},
				Outbound: "via:corp",
			}},
		},
	}

	out, detail := explainRoute(cfg, "office", "app.corp.example")
	if out != "via:corp" {
		t.Fatalf("out = %q, want via:corp", out)
	}
	if !strings.Contains(detail, "rule #1") {
		t.Fatalf("detail = %q, want rule explanation", detail)
	}
}

func TestExplainRoute_ManualModeDoesNotGuessYAMLPolicy(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeManual},
		Routing: config.Routing{
			Default: "via:corp",
		},
	}

	out, detail := explainRoute(cfg, "office", "app.corp.example")
	if out != "manual" {
		t.Fatalf("out = %q, want manual", out)
	}
	if !strings.Contains(detail, "does not interpret") {
		t.Fatalf("detail = %q, want manual-mode caveat", detail)
	}
}
