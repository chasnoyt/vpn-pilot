//go:build e2e_winnet && windows

package winnet

// Live parity check: go test -tags=e2e_winnet -run TestLive -v ./internal/winnet/
// AdapterStateByAlias / InterfaceDNSServersByIndex replaced Get-NetAdapter and
// Get-DnsClientServerAddress in dnscleanup and tunnelhealth. For every adapter
// the cmdlet sees, both must agree on: ifIndex, "Up" vs not-"Up" (the only
// status the callers branch on), and the configured DNS list in order (the
// cmdlet's extra fec0:0:0:ffff::1-3 site-local fallback excluded).

import (
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

func TestLive_AdapterStateAndDNSMatchCmdlets(t *testing.T) {
	script := `Get-NetAdapter -IncludeHidden | ForEach-Object {
  $i=$_.ifIndex
  $d=@((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv4 -EA SilentlyContinue).ServerAddresses)+@((Get-DnsClientServerAddress -InterfaceIndex $i -AddressFamily IPv6 -EA SilentlyContinue).ServerAddresses)
  "$($_.Name)|$($_.Status)|$i|$(($d | Where-Object { $_ }) -join ',')" }`
	out, err := exec.Command("pwsh", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		t.Fatalf("cmdlets: %v", err)
	}
	checked := 0
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		parts := strings.SplitN(strings.TrimSpace(line), "|", 4)
		if len(parts) != 4 {
			continue
		}
		name, status := parts[0], parts[1]
		idx, _ := strconv.Atoi(parts[2])
		st, err := AdapterStateByAlias(name)
		if err != nil {
			t.Errorf("%q: native lookup failed: %v", name, err)
			continue
		}
		if st.IfIndex != idx {
			t.Errorf("%q: ifIndex native=%d cmdlet=%d", name, st.IfIndex, idx)
		}
		if (st.Status == "Up") != strings.EqualFold(status, "Up") {
			t.Errorf("%q: status native=%s cmdlet=%s", name, st.Status, status)
		}
		var want []string
		for _, s := range strings.Split(parts[3], ",") {
			if s = strings.TrimSpace(s); s != "" && !strings.HasPrefix(strings.ToLower(s), "fec0:0:0:ffff::") {
				want = append(want, s)
			}
		}
		got, err := InterfaceDNSServersByIndex(idx)
		if err != nil {
			t.Errorf("%q: native DNS failed: %v", name, err)
			continue
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%q: DNS native=%v cmdlet=%v", name, got, want)
		}
		checked++
		t.Logf("%-38s %-12s if=%-3d dns=%v", name, st.Status, st.IfIndex, got)
	}
	if checked == 0 {
		t.Fatal("no adapters compared")
	}
}
