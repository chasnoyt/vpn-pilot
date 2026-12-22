package discover

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/sysexe"
)

// DNSCacheEntry is one row of `Get-DnsClientCache`. Type is the DNS record
// type as a string ("A", "AAAA", "CNAME", "PTR", ...). Data is the resolved
// value (IP or canonical name). TTL is the seconds remaining before Windows
// drops the cached entry.
type DNSCacheEntry struct {
	Name string
	Data string
	Type string
	TTL  int
}

// dnsCacheFn is the PowerShell seam.
var dnsCacheFn = powerShellDNSCache

// DNSCache returns currently cached DNS resolutions on the machine. Best-
// effort: a PowerShell failure or non-Windows platform returns nil with no
// error so callers treat empty as "we don't know".
func DNSCache() []DNSCacheEntry {
	entries, err := dnsCacheFn(2 * time.Second)
	if err != nil {
		return nil
	}
	return entries
}

func powerShellDNSCache(timeout time.Duration) ([]DNSCacheEntry, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	script := `Get-DnsClientCache -ErrorAction SilentlyContinue | ` +
		`Select-Object Name, Data, ` +
		`@{Name='Type';Expression={[string]$_.Type}}, ` +
		`@{Name='TTL';Expression={[int]$_.TimeToLive}} | ` +
		`ConvertTo-Json -Compress`
	cmd := exec.CommandContext(ctx, sysexe.Path("powershell"), "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := boundedexec.Output(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return parseDNSCache(out)
}

type dnsCacheRow struct {
	Name string `json:"Name"`
	Data string `json:"Data"`
	Type any    `json:"Type"`
	TTL  any    `json:"TTL"`
}

// parseDNSCache handles the array / single-object shapes ConvertTo-Json
// emits depending on row count, and tolerates the assorted Type field shapes
// across PowerShell versions (string name, integer enum value).
func parseDNSCache(raw []byte) ([]DNSCacheEntry, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" {
		return nil, nil
	}
	if trimmed[0] == '[' {
		var rows []dnsCacheRow
		if err := json.Unmarshal([]byte(trimmed), &rows); err != nil {
			return nil, err
		}
		return rowsToCache(rows), nil
	}
	var one dnsCacheRow
	if err := json.Unmarshal([]byte(trimmed), &one); err != nil {
		return nil, err
	}
	return rowsToCache([]dnsCacheRow{one}), nil
}

func rowsToCache(in []dnsCacheRow) []DNSCacheEntry {
	out := make([]DNSCacheEntry, 0, len(in))
	for _, r := range in {
		name := strings.TrimSpace(r.Name)
		if name == "" {
			continue
		}
		out = append(out, DNSCacheEntry{
			Name: name,
			Data: strings.TrimSpace(r.Data),
			Type: dnsCacheTypeString(r.Type),
			TTL:  coerceTTL(r.TTL),
		})
	}
	return out
}

// dnsCacheTypeString normalises the assorted Type forms. Newer PowerShell
// emits the enum name as a string; older versions emit the integer value.
// Common DNS record types are mapped explicitly so the UI has stable labels.
func dnsCacheTypeString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return dnsRecordTypeName(int(x))
	}
	return ""
}

func dnsRecordTypeName(code int) string {
	// IANA-assigned subset that covers the everyday Windows resolver cache.
	switch code {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	}
	return ""
}

func coerceTTL(v any) int {
	switch x := v.(type) {
	case float64:
		if x < 0 {
			return 0
		}
		return int(x)
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return 0
		}
		var n int
		for _, c := range s {
			if c < '0' || c > '9' {
				return 0
			}
			n = n*10 + int(c-'0')
		}
		return n
	}
	return 0
}
