//go:build e2e_nrpt && windows

package nrptguard

// Live parity check: go test -tags=e2e_nrpt -v ./internal/nrptguard/
// The registry read (production) and the Get-DnsClientNrptRule parse (the
// PowerShell path it replaced) must describe the same table on this machine.

import (
	"context"
	"reflect"
	"sort"
	"testing"
	"time"

	"singbox-watchdog/internal/winnet"
)

func TestLive_RegistryReadMatchesCmdlet(t *testing.T) {
	rules, err := winnet.NRPTRules()
	if err != nil {
		t.Fatalf("registry read: %v", err)
	}
	native := snapshotsFromRegistry(rules)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	g := New(nil)
	g.nativeListFn = nil
	viaPS, err := g.listRules(ctx)
	if err != nil {
		t.Fatalf("cmdlet read: %v", err)
	}
	byName := func(s []nrptSnapshot) { sort.Slice(s, func(i, j int) bool { return s[i].Name < s[j].Name }) }
	byName(native)
	byName(viaPS)
	t.Logf("registry: %d rule(s), cmdlet: %d rule(s)", len(native), len(viaPS))
	for _, s := range native {
		t.Logf("  %s %s -> %v", s.Name, s.Namespace, s.NameServers)
	}
	if !reflect.DeepEqual(native, viaPS) {
		t.Fatalf("registry and cmdlet disagree\nregistry %#v\ncmdlet   %#v", native, viaPS)
	}
}
