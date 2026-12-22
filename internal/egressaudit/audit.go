package egressaudit

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"singbox-watchdog/internal/clientmeta"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/winnet"
	"singbox-watchdog/internal/winproc"
)

// Connection is one live outbound TCP connection attributed to a process.
// Process metadata is best-effort; Windows may hide Path for protected or
// cross-session processes, so callers should fall back to ProcessName.
type Connection struct {
	RemoteAddress string
	RemotePort    int
	PID           int
	ProcessName   string
	ProcessPath   string
}

// Test seams. Production wires winnet/winproc; tests substitute closures.
var (
	tcpTableFn        = winnet.TCPTable
	processSnapshotFn = winproc.Snapshot
	liveConnections   = LiveConnections
)

// LiveConnections snapshots established TCP connections and enriches them
// with process names/paths via iphlpapi!GetExtendedTcpTable + Toolhelp32 +
// QueryFullProcessImageName. Native path completes in <50 ms; the timeout
// argument is retained for caller-side budgeting only.
func LiveConnections(ctx context.Context, timeout time.Duration) ([]Connection, error) {
	_ = timeout
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rows, err := tcpTableFn(winnet.TCPTableAll)
	if err != nil {
		return nil, err
	}
	established := make([]winnet.TCPRow, 0, len(rows))
	for _, r := range rows {
		if r.State == winnet.TCPStateEstab {
			established = append(established, r)
		}
	}
	if len(established) == 0 {
		return nil, nil
	}
	return enrichConnections(established), nil
}

// enrichConnections projects winnet rows into Connection records and resolves
// PID → ProcessName/ProcessPath via a single winproc.Snapshot. Snapshot errors
// are swallowed: callers still get the IP/port pairs so audit allowlist checks
// can run, just without process attribution.
func enrichConnections(rows []winnet.TCPRow) []Connection {
	pidSet := make(map[uint32]bool, len(rows))
	for _, r := range rows {
		if r.OwningPID > 0 {
			pidSet[r.OwningPID] = true
		}
	}
	procs := map[uint32]winproc.ProcessInfo{}
	if snap, err := processSnapshotFn(); err == nil {
		for _, p := range snap {
			if pidSet[p.PID] {
				procs[p.PID] = p
			}
		}
	}
	out := make([]Connection, 0, len(rows))
	for _, r := range rows {
		remote := r.RemoteAddr.Addr()
		port := int(r.RemoteAddr.Port())
		if !remote.IsValid() || port <= 0 {
			continue
		}
		c := Connection{
			RemoteAddress: remote.String(),
			RemotePort:    port,
			PID:           int(r.OwningPID),
		}
		if p, ok := procs[r.OwningPID]; ok {
			c.ProcessName = p.Name
			c.ProcessPath = p.Path
		}
		out = append(out, c)
	}
	return out
}

// Run snapshots live connections and returns warning findings for endpoints
// opened by audited client processes that are not present in the configured
// allowlist. It never blocks traffic.
func Run(ctx context.Context, cfg *config.Config, profile string) []events.ConfigFinding {
	if cfg == nil || !cfg.Security.EgressAudit.Enabled {
		return nil
	}
	timeout := cfg.Security.EgressAudit.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	conns, err := liveConnections(ctx, timeout)
	if err != nil {
		return []events.ConfigFinding{{
			Level:      1,
			Field:      "security.egress_audit",
			Message:    "egress audit snapshot failed: " + err.Error(),
			Suggestion: "run from an elevated shell and refresh diagnostics; no traffic was blocked",
		}}
	}
	return Analyze(cfg, profile, conns)
}

func Analyze(cfg *config.Config, profile string, conns []Connection) []events.ConfigFinding {
	targets := auditTargets(cfg, profile)
	if len(targets) == 0 {
		return nil
	}
	var out []events.ConfigFinding
	for _, target := range targets {
		spec := cfg.Clients[target]
		policy := cfg.Security.EgressAudit.Clients[target]
		unknown := unknownEndpoints(spec, policy, conns)
		if len(unknown) == 0 {
			continue
		}
		out = append(out, events.ConfigFinding{
			Level:  1,
			Field:  "security.egress_audit.clients." + target,
			Client: target,
			Message: fmt.Sprintf("%s opened outbound endpoint(s) outside the egress audit allowlist: %s",
				target, strings.Join(unknown, ", ")),
			Suggestion: fmt.Sprintf("review these learned endpoint(s); if they are trusted VPN nodes, add them under security.egress_audit.clients.%s.allow. No blocking was applied.", target),
		})
	}
	return out
}

func auditTargets(cfg *config.Config, profile string) []string {
	if len(cfg.Security.EgressAudit.Clients) > 0 {
		out := make([]string, 0, len(cfg.Security.EgressAudit.Clients))
		for name := range cfg.Security.EgressAudit.Clients {
			if _, ok := cfg.Clients[name]; ok {
				out = append(out, name)
			}
		}
		sort.Strings(out)
		return out
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	members := cfg.Profiles[profile]
	out := make([]string, 0, len(members))
	for _, name := range members {
		spec, ok := cfg.Clients[name]
		if !ok {
			continue
		}
		if spec.Type == config.TypeProxy && clientmeta.HasReliableProcessIdentity(spec) {
			out = append(out, name)
		}
	}
	return out
}

func unknownEndpoints(spec config.ClientSpec, policy config.EgressAuditPolicy, conns []Connection) []string {
	seen := map[string]bool{}
	for _, c := range conns {
		if !belongsToClient(spec, c) || skipRemote(c.RemoteAddress) {
			continue
		}
		if endpointAllowed(policy, c.RemoteAddress, c.RemotePort) {
			continue
		}
		key := net.JoinHostPort(c.RemoteAddress, fmt.Sprint(c.RemotePort))
		seen[key] = true
	}
	out := make([]string, 0, len(seen))
	for key := range seen {
		out = append(out, key)
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = append(out[:8], fmt.Sprintf("+%d more", len(out)-8))
	}
	return out
}

func belongsToClient(spec config.ClientSpec, c Connection) bool {
	procName := strings.ToLower(strings.TrimSuffix(c.ProcessName, ".exe"))
	procPath := normalizedPath(c.ProcessPath)
	if spec.Path != "" {
		wantPath := normalizedPath(spec.Path)
		if procPath != "" && procPath == wantPath {
			return true
		}
		wantBase := strings.ToLower(strings.TrimSuffix(filepath.Base(spec.Path), ".exe"))
		if wantBase != "" && procName == wantBase {
			return true
		}
	}
	for _, needle := range clientmeta.ProcessNeedles(spec) {
		needle = strings.ToLower(strings.TrimSpace(needle))
		if needle == "" {
			continue
		}
		if strings.Contains(procName, needle) || strings.Contains(procPath, needle) {
			return true
		}
	}
	return false
}

func normalizedPath(p string) string {
	p = strings.Trim(strings.TrimSpace(p), `"`)
	if p == "" {
		return ""
	}
	return strings.ToLower(filepath.Clean(p))
}

func skipRemote(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	return addr.IsLoopback() || addr.IsUnspecified()
}

func endpointAllowed(policy config.EgressAuditPolicy, rawAddress string, port int) bool {
	for _, allowed := range policy.Allow {
		if allowed.Port != port {
			continue
		}
		if addressMatches(allowed.Address, rawAddress) {
			return true
		}
	}
	return false
}

func addressMatches(pattern, raw string) bool {
	pattern = strings.TrimSpace(pattern)
	raw = strings.TrimSpace(raw)
	if strings.EqualFold(pattern, raw) {
		return true
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return false
	}
	if prefix, err := netip.ParsePrefix(pattern); err == nil {
		return prefix.Contains(addr)
	}
	if paddr, err := netip.ParseAddr(pattern); err == nil {
		return paddr == addr
	}
	return false
}
