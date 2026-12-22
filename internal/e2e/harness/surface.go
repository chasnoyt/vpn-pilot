//go:build e2e_full && windows

package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// RequireKaringSurface verifies that Karing is currently listening on
// 127.0.0.1:port. Layer 2 does NOT launch Karing (its real-world startup
// involves a tray icon and is not silent), so the test bails with an
// instructional t.Skip when the port is not bound. Distinct from
// internal/process.IsPortListening which is wired to the production
// activator's retry loop — the test only needs a one-shot probe.
func RequireKaringSurface(t *testing.T, port int) {
	t.Helper()
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	conn, err := net.DialTimeout("tcp", addr, 1*time.Second)
	if err != nil {
		t.Skipf("Karing surface not detected at %s — start Karing (tray) and ensure proxy port %d is enabled (see hint in config.example.yaml). Dial error: %v",
			addr, port, err)
	}
	_ = conn.Close()
}

// MaybeOpenVPNSurface checks whether the named OpenVPN adapter is up and
// has a usable IPv4. Returns the IP and true on success; on absent /
// disconnected adapter it logs the exact reason and returns (nil, false)
// so the caller can skip OpenVPN cases gracefully — the test continues
// running its Karing cases instead of bailing wholesale.
//
// Empty adapter name is treated as "OpenVPN cases disabled by env" and
// quietly returns false.
func MaybeOpenVPNSurface(t *testing.T, adapter string) (net.IP, bool) {
	t.Helper()
	if strings.TrimSpace(adapter) == "" {
		t.Logf("OpenVPN adapter unset in env — OpenVPN cases will be skipped")
		return nil, false
	}
	ip, status, err := lookupAdapterIPv4(adapter)
	if err != nil {
		t.Logf("OpenVPN adapter %q not queryable (%v) — OpenVPN cases will be skipped", adapter, err)
		return nil, false
	}
	if !strings.EqualFold(status, "Up") {
		t.Logf("OpenVPN adapter %q is %q (need Up) — connect the tunnel before running Layer 2 if you want OpenVPN cases", adapter, status)
		return nil, false
	}
	if ip == nil {
		t.Logf("OpenVPN adapter %q is Up but has no IPv4 yet — OpenVPN cases will be skipped", adapter)
		return nil, false
	}
	return ip, true
}

// lookupAdapterIPv4 shells out to PowerShell to read the named adapter's
// status and first IPv4. Reuses the project's pattern of one-shot
// PowerShell queries (see internal/routediag, internal/egressaudit) instead
// of pulling in iphlpapi cgo bindings.
func lookupAdapterIPv4(adapter string) (net.IP, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	script := fmt.Sprintf(`
$adapter = Get-NetAdapter -Name %q -ErrorAction SilentlyContinue | Select-Object -First 1
if ($null -eq $adapter) { Write-Output 'null'; exit 0 }
$ip = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
      Where-Object { -not $_.IPAddress.StartsWith('169.254.') } |
      Select-Object -First 1 -ExpandProperty IPAddress
[pscustomobject]@{ Status = [string]$adapter.Status; IPAddress = $ip } | ConvertTo-Json -Compress
`, adapter)
	out, err := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", script).Output()
	if err != nil {
		return nil, "", err
	}
	trimmed := strings.TrimSpace(string(out))
	if trimmed == "" || trimmed == "null" {
		return nil, "absent", nil
	}
	var rec struct {
		Status    string `json:"Status"`
		IPAddress string `json:"IPAddress"`
	}
	if err := json.Unmarshal([]byte(trimmed), &rec); err != nil {
		return nil, "", fmt.Errorf("parse adapter snapshot %q: %w", trimmed, err)
	}
	if strings.TrimSpace(rec.IPAddress) == "" {
		return nil, rec.Status, nil
	}
	ip := net.ParseIP(rec.IPAddress)
	if ip == nil {
		return nil, rec.Status, fmt.Errorf("invalid IP from PowerShell: %q", rec.IPAddress)
	}
	return ip.To4(), rec.Status, nil
}
