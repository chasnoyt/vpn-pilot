//go:build windows

package killswitch

import (
	"os"
	"strings"
	"testing"
)

func TestNetshCmdLine_QuotesValuesWithSpaces(t *testing.T) {
	got := netshCmdLine(`C:\Windows\System32\netsh.exe`, []string{"advfirewall", "firewall", "add", "rule", "name=" + RuleName, "remoteip=192.0.2.10/32", "description=two words"})
	want := `"C:\Windows\System32\netsh.exe" advfirewall firewall add rule name=vpn-pilot-killswitch remoteip=192.0.2.10/32 description="two words"`
	if got != want {
		t.Fatalf("cmdline =\n%s\nwant\n%s", got, want)
	}
	if strings.Contains(ruleDescription, `"`) {
		t.Fatal("the description must not contain a double quote: netsh has no escape for it")
	}
}

// The policy store is readable without elevation; a host with no rule of
// ours returns an empty list, not an error.
func TestListInstalled_ReadsThePolicyStore(t *testing.T) {
	if os.Getenv("SystemRoot") == "" {
		t.Skip("no Windows system root")
	}
	if _, err := listInstalled(); err != nil {
		t.Fatalf("listInstalled: %v", err)
	}
}
