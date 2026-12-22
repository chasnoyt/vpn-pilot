package discover

import (
	"bufio"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestParseHostsLine_Empty(t *testing.T) {
	if _, ok := parseHostsLine(""); ok {
		t.Errorf("empty line should not parse")
	}
	if _, ok := parseHostsLine("   "); ok {
		t.Errorf("blank line should not parse")
	}
	if _, ok := parseHostsLine("# only a comment"); ok {
		t.Errorf("comment-only should not parse")
	}
}

func TestParseHostsLine_NoIP(t *testing.T) {
	if _, ok := parseHostsLine("notanip somehost"); ok {
		t.Errorf("invalid IP should not parse")
	}
}

func TestParseHostsLine_BasicMapping(t *testing.T) {
	got, ok := parseHostsLine("192.168.1.10 printer.lan home-printer")
	if !ok {
		t.Fatalf("expected parse")
	}
	want := HostsEntry{IP: "192.168.1.10", Hostnames: []string{"printer.lan", "home-printer"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v want %+v", got, want)
	}
}

func TestParseHostsLine_WithComment(t *testing.T) {
	got, ok := parseHostsLine("10.0.0.5  vpn.corp.example  # work VPN gateway")
	if !ok {
		t.Fatal("expected parse")
	}
	if got.IP != "10.0.0.5" {
		t.Errorf("ip: %q", got.IP)
	}
	if got.Comment != "work VPN gateway" {
		t.Errorf("comment: %q", got.Comment)
	}
	if len(got.Hostnames) != 1 || got.Hostnames[0] != "vpn.corp.example" {
		t.Errorf("hostnames: %v", got.Hostnames)
	}
}

func TestParseHostsLine_IPv6(t *testing.T) {
	got, ok := parseHostsLine("fe80::1 router.lan")
	if !ok {
		t.Fatal("expected parse")
	}
	if got.IP != "fe80::1" {
		t.Errorf("ipv6: %q", got.IP)
	}
}

func TestIsLocalhostEntry(t *testing.T) {
	cases := []struct {
		name string
		e    HostsEntry
		want bool
	}{
		{"plain v4", HostsEntry{IP: "127.0.0.1", Hostnames: []string{"localhost"}}, true},
		{"v6 loopback", HostsEntry{IP: "::1", Hostnames: []string{"ip6-localhost", "ip6-loopback"}}, true},
		{"v4 with override", HostsEntry{IP: "127.0.0.1", Hostnames: []string{"myapp.local"}}, false},
		{"non-localhost", HostsEntry{IP: "192.168.1.1", Hostnames: []string{"router"}}, false},
	}
	for _, tc := range cases {
		if got := isLocalhostEntry(tc.e); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.name, got, tc.want)
		}
	}
}

func TestParseHosts_FiltersLocalhostAndKeepsOthers(t *testing.T) {
	raw := `# Default Windows hosts file
# Copyright (c) 1993-2009 Microsoft Corp.

#  127.0.0.1       localhost
#  ::1             localhost

127.0.0.1 localhost
::1 localhost ip6-localhost ip6-loopback

192.168.1.10 printer.lan
10.0.0.5 vpn.corp.example   # corporate gateway
127.0.0.1 myapp.test  # app override that should NOT be filtered
junk-line-no-ip
`
	out := parseHosts(bufio.NewScanner(strings.NewReader(raw)))
	if len(out) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(out), out)
	}
	if out[0].IP != "192.168.1.10" {
		t.Errorf("entry 0: %+v", out[0])
	}
	if out[1].IP != "10.0.0.5" || out[1].Comment != "corporate gateway" {
		t.Errorf("entry 1: %+v", out[1])
	}
	if out[2].IP != "127.0.0.1" || out[2].Hostnames[0] != "myapp.test" {
		t.Errorf("entry 2 should keep app override: %+v", out[2])
	}
}

func TestHosts_StubFileNotFound(t *testing.T) {
	orig := hostsPathFn
	t.Cleanup(func() { hostsPathFn = orig })
	hostsPathFn = func() string { return filepath.Join(t.TempDir(), "missing-hosts") }

	if got := Hosts(); got != nil {
		t.Errorf("missing file should yield nil, got %v", got)
	}
}

func TestHosts_StubReadsFromFile(t *testing.T) {
	orig := hostsPathFn
	t.Cleanup(func() { hostsPathFn = orig })

	tmp := filepath.Join(t.TempDir(), "hosts")
	content := "192.168.1.10 printer.lan\n# comment\n10.0.0.5 vpn.corp.example  # gateway\n"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	hostsPathFn = func() string { return tmp }

	got := Hosts()
	if len(got) != 2 {
		t.Fatalf("got %d entries: %+v", len(got), got)
	}
}

func TestHosts_StubEmptyPath(t *testing.T) {
	orig := hostsPathFn
	t.Cleanup(func() { hostsPathFn = orig })
	hostsPathFn = func() string { return "" }
	if got := Hosts(); got != nil {
		t.Errorf("empty path should yield nil, got %v", got)
	}
}
