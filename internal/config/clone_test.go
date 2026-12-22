package config

import (
	"path/filepath"
	"reflect"
	"testing"
)

// cloneFixture covers every reference-typed corner of the schema: maps of
// structs with slices, map of slices, nested struct slices, a *bool, and the
// untyped override payloads (slices of map[string]any, patch values holding
// nested maps). Built fresh on every call so tests can compare against a
// pristine twin after mutating a clone.
func cloneFixture() *Config {
	strict := true
	return &Config{
		SchemaVersion:  1,
		DefaultProfile: "home",
		Clients: map[string]ClientSpec{
			"ov": {Type: "tunnel", Kind: "openvpn", Adapter: "OpenVPN TAP", Path: `C:\ovpn.exe`, Args: []string{"--config", "a.ovpn"}},
			"kr": {Type: "proxy", Kind: "karing", Args: nil},
		},
		Profiles: map[string][]string{"home": {"ov", "kr"}, "away": {"kr"}},
		AccessGroups: map[string]AccessGroup{
			"corp": {Via: "ov", Domains: []string{".corp.example"}, IPCidrs: []string{"10.0.0.0/8"}, DNS: AccessGroupDNS{Servers: []string{"10.0.0.53"}}},
		},
		Routing: Routing{
			Default: "via:kr",
			Rules: []RouteRule{
				{Match: RouteMatch{DomainSuffix: []string{"example.com"}, Port: []int{443}}, Outbound: "direct"},
			},
		},
		DNS: DNS{
			Servers: []DNSServer{{Tag: "cf", Address: "https://1.1.1.1/dns-query"}},
			Rules:   []DNSRule{{DomainSuffix: []string{".corp.example"}, Server: "cf"}},
		},
		SingBox: SingBox{
			TUNStrictRoute:  &strict,
			TUNRouteAddress: []string{}, // explicit empty, distinct from nil
			Overrides: Overrides{
				ExtraInbounds: []map[string]any{{"type": "http", "listen_port": 18083, "tags": []any{"a", "b"}}},
				Patches:       []JSONPatchOp{{Op: "add", Path: "/route/x", Value: map[string]any{"nested": []any{1, "two"}}}},
			},
		},
		Egress: Egress{ExpectByProfile: map[string]EgressExpect{"home": {Country: "NL"}}},
	}
}

func TestClone_EqualAndIndependent(t *testing.T) {
	orig := cloneFixture()
	c := orig.Clone()
	if c == orig {
		t.Fatal("Clone returned the same pointer")
	}
	if !reflect.DeepEqual(orig, c) {
		t.Fatal("Clone is not deep-equal to the original")
	}

	// Mutate the clone through every reference type it holds.
	c.Clients["ov"] = ClientSpec{Type: "proxy"}
	c.Clients["new"] = ClientSpec{}
	c.Profiles["home"][0] = "zzz"
	c.Profiles["home"] = append(c.Profiles["home"], "extra")
	g := c.AccessGroups["corp"]
	g.Domains[0] = ".mutated"
	g.DNS.Servers = append(g.DNS.Servers, "9.9.9.9")
	c.AccessGroups["corp"] = g
	c.Routing.Rules[0].Match.DomainSuffix[0] = "mutated"
	c.Routing.Rules[0].Match.Port[0] = 1
	c.Routing.Rules = append(c.Routing.Rules, RouteRule{Outbound: "block"})
	c.DNS.Servers[0].Tag = "mutated"
	c.DNS.Rules[0].DomainSuffix[0] = ".mutated"
	*c.SingBox.TUNStrictRoute = false
	c.SingBox.Overrides.ExtraInbounds[0]["type"] = "socks"
	c.SingBox.Overrides.ExtraInbounds[0]["tags"].([]any)[0] = "mutated"
	c.SingBox.Overrides.Patches[0].Value.(map[string]any)["nested"].([]any)[0] = 99
	c.Egress.ExpectByProfile["home"] = EgressExpect{Country: "XX"}

	if !reflect.DeepEqual(orig, cloneFixture()) {
		t.Fatal("mutating the clone changed the original — shared memory survived Clone")
	}
}

// nil vs empty carries meaning for the generator (tun_route_address: nil =
// apply the /1 default, [] = emit none), so Clone must not normalize either.
func TestClone_PreservesNilVersusEmpty(t *testing.T) {
	c := cloneFixture().Clone()
	if c.SingBox.TUNRouteAddress == nil || len(c.SingBox.TUNRouteAddress) != 0 {
		t.Fatalf("explicit empty slice must stay empty non-nil, got %#v", c.SingBox.TUNRouteAddress)
	}
	if c.SingBox.TUNRouteExcludeAddress != nil {
		t.Fatalf("nil slice must stay nil, got %#v", c.SingBox.TUNRouteExcludeAddress)
	}
	if spec := c.Clients["kr"]; spec.Args != nil {
		t.Fatalf("nil nested slice must stay nil, got %#v", spec.Args)
	}
	if c.NRPT.Rules != nil || c.Supervisor.TUNAdapters != nil {
		t.Fatal("untouched nil slices must stay nil")
	}
}

func TestClone_NilReceiver(t *testing.T) {
	var c *Config
	if c.Clone() != nil {
		t.Fatal("nil receiver must clone to nil")
	}
}

// The shipped example config exercises the full schema as users write it;
// a clone of it must be indistinguishable from the loaded original.
func TestClone_ExampleConfigRoundTrip(t *testing.T) {
	cfg, _, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatalf("config.example.yaml failed to load: %v", err)
	}
	if !reflect.DeepEqual(cfg, cfg.Clone()) {
		t.Fatal("clone of config.example.yaml differs from the original")
	}
}
