package nrptguard

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"singbox-watchdog/internal/winnet"
)

// The registry read must hand the reconcile exactly what the cmdlet parse
// did: Name = the rule's subkey, order of servers kept, several namespaces
// space-joined (as "$($_.Namespace)" printed them), namespace-less rules out.
func TestSnapshotsFromRegistry_MatchesCmdletParse(t *testing.T) {
	rules := []winnet.NRPTRule{
		{Key: "{R1}", Namespace: []string{".corp-y.example"}, NameServers: []string{"172.19.0.2", "192.0.2.52", "192.0.2.53"}},
		{Key: "{R2}", Namespace: []string{".a.example", ".b.example"}, NameServers: []string{"10.0.0.1"}},
		{Key: "{R3}", NameServers: []string{"10.0.0.9"}},
	}
	got := snapshotsFromRegistry(rules)
	want := parseNrptList("{R1}|.corp-y.example|172.19.0.2,192.0.2.52,192.0.2.53\n{R2}|.a.example .b.example|10.0.0.1\n")
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("registry snapshots differ from the cmdlet parse\n got %#v\nwant %#v", got, want)
	}
}

func TestListRules_NativeFirstPowerShellFallback(t *testing.T) {
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "Get-DnsClientNrptRule") {
			return "{PS}|.ps.example|10.0.0.2\n", nil
		}
		return "", errors.New("unexpected command: " + cmd)
	})

	g.nativeListFn = func() ([]winnet.NRPTRule, error) {
		return []winnet.NRPTRule{{Key: "{N}", Namespace: []string{".native.example"}, NameServers: []string{"10.0.0.1"}}}, nil
	}
	snaps, err := g.listRules(context.Background())
	if err != nil || len(snaps) != 1 || snaps[0].Name != "{N}" {
		t.Fatalf("native read: %v %#v", err, snaps)
	}
	if n := stub.callCount("Get-DnsClientNrptRule"); n != 0 {
		t.Fatalf("native read still spawned PowerShell %d time(s)", n)
	}

	g.nativeListFn = func() ([]winnet.NRPTRule, error) { return nil, errors.New("registry unavailable") }
	snaps, err = g.listRules(context.Background())
	if err != nil || len(snaps) != 1 || snaps[0].Name != "{PS}" {
		t.Fatalf("fallback read: %v %#v", err, snaps)
	}
}
