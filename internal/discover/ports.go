package discover

import (
	"context"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/sysexe"
	"singbox-watchdog/internal/winnet"
	"singbox-watchdog/internal/winproc"
)

// Port is one listening TCP endpoint on the local machine. ProcessName is
// best-effort — winnet.TCPTable returns OwningPID, then winproc.Snapshot
// resolves the process name. Empty name means "didn't resolve" (process gone,
// access denied), not an error.
type Port struct {
	Port        int
	PID         int
	ProcessName string
}

// KnownSOCKSPorts is the short list surfaced in the wizard's proxy-port
// picker so users can confirm "yes, my v2rayN/Karing is here" without
// scanning the whole netstat output.
var KnownSOCKSPorts = []int{1080, 1081, 3067, 7890, 7891, 10808, 10809, 20170}

// Test seams. Production wires winnet/winproc; tests substitute closures.
var (
	tcpTableFn        = winnet.TCPTable
	processSnapshotFn = winproc.SnapshotNames
)

// ListeningPorts returns TCP ports currently in LISTEN state on the local
// machine. Diagnostic-grade: best-effort with a bounded fallback. winnet
// (iphlpapi!GetExtendedTcpTable) is the primary source; netstat is the
// non-Windows / kernel-failure fallback. An empty result means "we don't
// know" — callers should treat it as a soft signal, not a hard fact.
func ListeningPorts() []Port {
	if rows, err := tcpTableFn(winnet.TCPTableListen); err == nil && len(rows) > 0 {
		return projectListenPorts(rows)
	}
	if fallback, err := netstatListeningPorts(3 * time.Second); err == nil {
		return fallback
	}
	return nil
}

func projectListenPorts(rows []winnet.TCPRow) []Port {
	seen := make(map[int]bool, len(rows))
	out := make([]Port, 0, len(rows))
	for _, r := range rows {
		port := int(r.LocalAddr.Port())
		if port == 0 || seen[port] {
			continue
		}
		seen[port] = true
		out = append(out, Port{Port: port, PID: int(r.OwningPID)})
	}
	enrichWithProcessNames(out)
	return out
}

// enrichWithProcessNames fills Port.ProcessName via winproc.Snapshot. One
// snapshot per call instead of per-PID is the whole point — it replaces the
// previous PowerShell `Get-Process -Id` invocation. Modifies ports in place.
func enrichWithProcessNames(ports []Port) {
	pids := make(map[uint32]bool, len(ports))
	for _, p := range ports {
		if p.PID > 0 {
			pids[uint32(p.PID)] = true
		}
	}
	if len(pids) == 0 {
		return
	}
	snap, err := processSnapshotFn()
	if err != nil {
		return
	}
	names := make(map[uint32]string, len(snap))
	for _, ps := range snap {
		if pids[ps.PID] {
			names[ps.PID] = ps.Name
		}
	}
	for i := range ports {
		if ports[i].PID > 0 {
			ports[i].ProcessName = names[uint32(ports[i].PID)]
		}
	}
}

// netstatListeningPorts is the cross-platform / failure fallback. Used on
// non-Windows test runs and on the rare Windows kernel failure of winnet.
// Returns LISTEN-state TCP rows enriched with process names where possible.
func netstatListeningPorts(timeout time.Duration) ([]Port, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, sysexe.Path("netstat"), "-ano", "-p", "tcp")
	out, err := boundedexec.Output(ctx, cmd)
	if err != nil {
		return nil, err
	}
	ports := parseNetstatTCPListeners(string(out))
	enrichWithProcessNames(ports)
	return ports, nil
}

// parseNetstatTCPListeners extracts LISTENING rows from `netstat -ano -p tcp`
// output. Deduplicates by port; multiple bind addresses for one listener
// collapse to a single Port row.
func parseNetstatTCPListeners(raw string) []Port {
	seen := map[int]bool{}
	var out []Port
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 5 || !strings.EqualFold(fields[0], "TCP") {
			continue
		}
		state := fields[len(fields)-2]
		if !strings.EqualFold(state, "LISTENING") {
			continue
		}
		port, ok := localAddressPort(fields[1])
		if !ok || port == 0 || seen[port] {
			continue
		}
		pid, _ := strconv.Atoi(fields[len(fields)-1])
		seen[port] = true
		out = append(out, Port{Port: port, PID: pid})
	}
	return out
}

// localAddressPort extracts the port from "host:port" or "[ipv6]:port" forms
// that netstat emits.
func localAddressPort(addr string) (int, bool) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return 0, false
	}
	idx := strings.LastIndex(addr, ":")
	if idx < 0 || idx == len(addr)-1 {
		return 0, false
	}
	port, err := strconv.Atoi(addr[idx+1:])
	if err != nil {
		return 0, false
	}
	return port, true
}
