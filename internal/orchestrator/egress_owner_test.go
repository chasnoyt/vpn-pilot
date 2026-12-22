package orchestrator

import (
	"testing"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/process"
)

// egressOwnerHarness: karing is the default egress, ovpn carries the corp
// domain both for routes and for DNS (the 2026-10-03 shape).
func egressOwnerHarness(t *testing.T) (*Orchestrator, *stateActivator, *stateActivator) {
	t.Helper()
	cfg := &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Port: 3066},
			"ovpn":   {Type: config.TypeTunnel, Adapter: "OpenVPN TAP-Windows6"},
		},
		Profiles:       map[string][]string{"work": {"karing", "ovpn"}},
		DefaultProfile: "work",
		Routing: config.Routing{
			Default: "via:karing",
			Rules: []config.RouteRule{
				{Match: config.RouteMatch{DomainSuffix: []string{"corp.example"}}, Outbound: "via:ovpn"},
				{Match: config.RouteMatch{IPCidr: []string{"192.0.2.0/24"}}, Outbound: "via:ovpn"},
			},
		},
		DNS: config.DNS{
			Servers: []config.DNSServer{
				{Tag: "public", Address: "https://1.1.1.1/dns-query", Detour: "via:karing"},
				{Tag: "corp", Address: "192.0.2.15", Detour: "via:ovpn"},
			},
			Rules: []config.DNSRule{{DomainSuffix: []string{"corp.example"}, Server: "corp"}},
		},
	}
	karing := &stateActivator{st: activator.StateUp}
	ovpn := &stateActivator{st: activator.StateStarting}
	o := &Orchestrator{cfgPtr: newConfigSnapshot(cfg)}
	o.activeProfile.Store("work")
	o.setUnderlayClients([]clientEntry{{name: "karing", a: karing}, {name: "ovpn", a: ovpn}})
	return o, karing, ovpn
}

func TestEgressOwner_CorpNameWhileTunnelConnects(t *testing.T) {
	o, _, ovpn := egressOwnerHarness(t)

	got := o.egressOwner("jira.corp.example", true)
	want := process.EgressOwner{Client: "ovpn", Scoped: true, Ready: false}
	if got != want {
		t.Fatalf("connecting: got %+v, want %+v", got, want)
	}

	// Up, but the fail-closed guard has not re-opened the routes yet (its next
	// tick): flows still fail with EPERM, so not ready.
	ovpn.set(activator.StateUp)
	o.noteRouteVerdict("ovpn", true)
	if got := o.egressOwner("jira.corp.example", true); got.Ready {
		t.Errorf("routes held fail-closed: got %+v, want Ready=false", got)
	}
	o.noteRouteVerdict("ovpn", false)
	if got := o.egressOwner("jira.corp.example", true); !got.Ready {
		t.Errorf("up and released: got %+v, want Ready=true", got)
	}
}

func TestEgressOwner_DialedHostUsesRouteRules(t *testing.T) {
	o, _, _ := egressOwnerHarness(t)
	if got := o.egressOwner("192.0.2.15", false); got.Client != "ovpn" || !got.Scoped {
		t.Errorf("corp IP: got %+v, want ovpn/scoped", got)
	}
}

func TestEgressOwner_DefaultPathIsNotAttributed(t *testing.T) {
	o, karing, _ := egressOwnerHarness(t)
	karing.set(activator.StateDown)
	// No explicit rule: the real path is the profile's egress selector, which
	// the static prediction does not see — leave the line's own evidence alone.
	for _, tc := range []struct {
		host    string
		dnsName bool
	}{{"github.com", true}, {"198.51.100.4", false}} {
		if got := o.egressOwner(tc.host, tc.dnsName); got != (process.EgressOwner{}) {
			t.Errorf("%s: got %+v, want no attribution", tc.host, got)
		}
	}
}

func TestEgressOwner_DefaultEgressClientIsNotScoped(t *testing.T) {
	o, karing, _ := egressOwnerHarness(t)
	cfg := o.cfg().Clone()
	cfg.Routing.Rules = append(cfg.Routing.Rules,
		config.RouteRule{Match: config.RouteMatch{DomainSuffix: []string{"github.com"}}, Outbound: "via:karing"})
	o.PublishConfig(cfg)
	karing.set(activator.StateDown)
	if got := o.egressOwner("api.github.com", false); got.Client != "karing" || got.Scoped || got.Ready {
		t.Errorf("default egress client down: got %+v, want karing/unscoped/not ready", got)
	}
}

func TestEgressOwner_ClientOutsideRunningProfile(t *testing.T) {
	o, _, _ := egressOwnerHarness(t)
	o.setUnderlayClients([]clientEntry{})
	if got := o.egressOwner("jira.corp.example", true); got != (process.EgressOwner{}) {
		t.Errorf("unwatched client: got %+v, want no attribution (no evidence it is down)", got)
	}
}
