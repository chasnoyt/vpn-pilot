//go:build e2e_hostpin

// Live check of both signals against real hosts; the system hosts file is not
// touched (a temporary copy stands in for it).
//
//	$env:HOSTPIN_NAMES = 'intranet.corp.example,wiki.corp.example'
//	go test -tags=e2e_hostpin -v -count=1 ./internal/hostpin/
package hostpin

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLive_LearnBreakPinRecover(t *testing.T) {
	names := normalizeNames(strings.Split(os.Getenv("HOSTPIN_NAMES"), ","))
	if len(names) == 0 {
		t.Skip("set HOSTPIN_NAMES")
	}
	ctx := context.Background()
	original, err := os.ReadFile(defaultHostsPath())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	g := New(func(level, msg string) { t.Log(level, msg) })
	g.hostsPath = filepath.Join(dir, "hosts")
	g.flush = func() error { return nil }
	if err := os.WriteFile(g.hostsPath, original, 0o644); err != nil {
		t.Fatal(err)
	}
	s := Settings{Names: names, DNSServer: "172.19.0.2:53", StatePath: filepath.Join(dir, StateFileName)}
	theirs := hostNames(original)
	read := func() (map[string]netip.Addr, string) {
		body, err := os.ReadFile(g.hostsPath)
		if err != nil {
			t.Fatal(err)
		}
		rest, block, err := splitHosts(body)
		if err != nil {
			t.Fatal(err)
		}
		return block, string(rest)
	}

	g.Acquire(ctx, s)
	g.check(ctx, s) // the pilot's own DNS, really asked
	for _, n := range names {
		if !g.known[n].IsValid() {
			t.Fatalf("%s: no address learned from %s", n, s.DNSServer)
		}
		t.Logf("%s -> %s (listed in hosts by the user: %v)", n, g.known[n], theirs[n])
	}

	broken := s
	broken.DNSServer = "127.0.0.1:9" // nobody answers there
	g.check(ctx, broken)
	g.check(ctx, broken) // real TLS handshakes with the learned addresses
	block, rest := read()
	for _, n := range names {
		if theirs[n] {
			continue
		}
		if block[n] != g.known[n] {
			t.Errorf("%s not pinned: block=%v", n, block)
		}
	}
	if rest != string(original) {
		t.Error("the user's part of the hosts file changed")
	}

	g.check(ctx, s)
	g.check(ctx, s)
	if block, rest := read(); len(block) != 0 || rest != string(original) {
		t.Errorf("after recovery: block=%v, original restored=%v", block, rest == string(original))
	}

	// The certificate check must refuse an address that serves another name.
	if err := verifyTLS(ctx, g.known[names[0]], "not-this-host.example"); err == nil {
		t.Error("a certificate for another name was accepted")
	}
}
