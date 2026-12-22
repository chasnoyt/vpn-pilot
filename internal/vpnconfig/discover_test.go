package vpnconfig

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseOpenVPNProfileExtractsRoutingHints(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "corp.ovpn")
	if err := os.WriteFile(path, []byte(`
remote vpn.example.com 1194
route 10.20.0.0 255.255.0.0
dhcp-option DNS 10.1.1.1
dhcp-option DOMAIN corp.example.com
auth-user-pass secret.txt
`), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := parseOpenVPNProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Remotes) != 1 || p.Remotes[0].Host != "vpn.example.com" || p.Remotes[0].Port != "1194" {
		t.Fatalf("unexpected remotes: %#v", p.Remotes)
	}
	if len(p.Routes) != 1 || p.Routes[0] != "10.20.0.0/16" {
		t.Fatalf("unexpected routes: %#v", p.Routes)
	}
	if len(p.DNS) != 1 || p.DNS[0] != "10.1.1.1" {
		t.Fatalf("unexpected dns: %#v", p.DNS)
	}
	if len(p.Domains) != 1 || p.Domains[0] != "corp.example.com" {
		t.Fatalf("unexpected domains: %#v", p.Domains)
	}
}

func TestParseOpenVPNProfileDetectsRedirectGateway(t *testing.T) {
	tests := []struct {
		name string
		line string
		want string
	}{
		{name: "def1", line: "redirect-gateway def1", want: "redirect-gateway def1"},
		{name: "plain", line: "redirect-gateway", want: "redirect-gateway"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "corp.ovpn")
			body := []byte(`
# redirect-gateway def1
; redirect-gateway
remote vpn.example.com 1194
` + tt.line + `
`)
			if err := os.WriteFile(path, body, 0o644); err != nil {
				t.Fatal(err)
			}
			p, err := parseOpenVPNProfile(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(p.FullTunnel) != 1 {
				t.Fatalf("expected one full-tunnel hint, got %#v", p.FullTunnel)
			}
			if p.FullTunnel[0].Directive != tt.want {
				t.Fatalf("unexpected directive: got %q want %q", p.FullTunnel[0].Directive, tt.want)
			}
			if p.FullTunnel[0].Path != path {
				t.Fatalf("unexpected path: got %q want %q", p.FullTunnel[0].Path, path)
			}
			if len(p.Routes) != 1 || p.Routes[0] != "0.0.0.0/0" {
				t.Fatalf("unexpected routes: %#v", p.Routes)
			}
		})
	}
}

func TestDiscoverOpenVPNDirPicksUpNestedAndFlatLayouts(t *testing.T) {
	root := t.TempDir()
	flat := filepath.Join(root, "flat.ovpn")
	if err := os.WriteFile(flat, []byte("remote vpn.flat.example 1194\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	nestedDir := filepath.Join(root, "nested-profile")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatal(err)
	}
	nested := filepath.Join(nestedDir, "nested-profile.ovpn")
	if err := os.WriteFile(nested, []byte("remote vpn.nested.example 1194\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tooDeep := filepath.Join(root, "skip", "deep")
	if err := os.MkdirAll(tooDeep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tooDeep, "deep.ovpn"), []byte("remote vpn.deep.example 1194\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	got := discoverOpenVPNDir(root)
	if len(got) != 2 {
		t.Fatalf("expected 2 profiles (flat + nested), got %d: %#v", len(got), got)
	}
	hosts := map[string]bool{}
	for _, p := range got {
		if len(p.Remotes) > 0 {
			hosts[p.Remotes[0].Host] = true
		}
	}
	if !hosts["vpn.flat.example"] {
		t.Fatalf("flat layout profile not found: %#v", got)
	}
	if !hosts["vpn.nested.example"] {
		t.Fatalf("nested layout profile not found: %#v", got)
	}
	if hosts["vpn.deep.example"] {
		t.Fatalf("profile at depth >1 should NOT be picked up: %#v", got)
	}
}

func TestParseAnyConnectProfileExtractsHosts(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "corp.xml")
	if err := os.WriteFile(path, []byte(`
<AnyConnectProfile>
  <ServerList>
    <HostEntry>
      <HostName>Corp</HostName>
      <HostAddress>vpn.corp.example.com</HostAddress>
    </HostEntry>
  </ServerList>
</AnyConnectProfile>
`), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := parseAnyConnectProfile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Hosts) != 2 {
		t.Fatalf("unexpected hosts: %#v", p.Hosts)
	}
	if len(p.Domains) != 1 || p.Domains[0] != "vpn.corp.example.com" {
		t.Fatalf("unexpected domains: %#v", p.Domains)
	}
}
