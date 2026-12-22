package discover

import (
	"sort"

	"singbox-watchdog/internal/winnet"
)

// InboundConn is one remote peer connected IN to a local listening port,
// attributed to the owning (listening) process. RemoteAddr/RemotePort is the
// peer that connected; LocalPort is the listener it reached. ProcessName is
// best-effort (empty = unresolved under a non-elevated shell or a vanished PID,
// not an error).
type InboundConn struct {
	LocalPort   int
	RemoteAddr  string
	RemotePort  int
	PID         int
	ProcessName string
}

// InboundConnections returns ESTABLISHED TCP connections whose LOCAL endpoint
// is one of this machine's LISTEN ports and whose remote peer is a real off-box
// address (non-loopback, non-unspecified) -- i.e. "someone connected IN to a
// local server". A single winnet.TCPTable(TCPTableAll) call supplies BOTH the
// LISTEN set (rows in TCPStateListen) and the ESTABLISHED rows, so there is no
// second syscall; one winproc.Snapshot resolves PID -> process name.
//
// This is sourced from the OS TCP table on purpose: clash_api /connections
// reports sing-box-routed EGRESS flows, not OS-level inbound sockets, so it
// cannot answer "who is connected to a local listener". Diagnostic-grade and
// best-effort: an empty result means "no off-box inbound / we don't know", not
// a hard fact. TCP-only -- iphlpapi has no per-peer inbound UDP attribution.
func InboundConnections() []InboundConn {
	rows, err := tcpTableFn(winnet.TCPTableAll)
	if err != nil || len(rows) == 0 {
		return nil
	}
	listen := make(map[uint16]bool, len(rows))
	for _, r := range rows {
		if r.State == winnet.TCPStateListen {
			listen[r.LocalAddr.Port()] = true
		}
	}
	if len(listen) == 0 {
		return nil
	}
	out := make([]InboundConn, 0)
	for _, r := range rows {
		if r.State != winnet.TCPStateEstab {
			continue
		}
		lp := r.LocalAddr.Port()
		// Local port not in the LISTEN set => this row is an OUTBOUND
		// connection (ephemeral source port), not inbound to a listener.
		if lp == 0 || !listen[lp] {
			continue
		}
		ra := r.RemoteAddr.Addr()
		// Loopback / unspecified peer = intra-host, not an off-box inbound.
		if !ra.IsValid() || ra.IsLoopback() || ra.IsUnspecified() {
			continue
		}
		out = append(out, InboundConn{
			LocalPort:  int(lp),
			RemoteAddr: ra.String(),
			RemotePort: int(r.RemoteAddr.Port()),
			PID:        int(r.OwningPID),
		})
	}
	enrichInboundProcessNames(out)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].LocalPort != out[j].LocalPort {
			return out[i].LocalPort < out[j].LocalPort
		}
		if out[i].RemoteAddr != out[j].RemoteAddr {
			return out[i].RemoteAddr < out[j].RemoteAddr
		}
		return out[i].RemotePort < out[j].RemotePort
	})
	return out
}

// LoopbackConnectorProcess best-effort resolves the process that owns the
// loopback TCP connection whose ephemeral LOCAL port is sourcePort (i.e. the
// local client that knocked on a pilot inbound). It answers "who spoke the
// wrong protocol to :18080" for the handshake-errors panel. destPort>0 narrows
// the match to connections aimed at that loopback port; destPort<=0 matches any.
//
// Best-effort and inherently racy: the offending handshake connection is
// short-lived, so a hit depends on the OS TCP table still carrying the row when
// this runs. Returns ("",0) when the row is gone or its owning PID is
// unavailable (e.g. a TIME_WAIT remnant). A retrying misconfigured client
// reconnects continuously, so repeated calls converge on a name.
func LoopbackConnectorProcess(sourcePort, destPort int) (string, int) {
	if sourcePort <= 0 {
		return "", 0
	}
	rows, err := tcpTableFn(winnet.TCPTableAll)
	if err != nil {
		return "", 0
	}
	for _, r := range rows {
		la := r.LocalAddr
		if int(la.Port()) != sourcePort || !la.Addr().IsLoopback() {
			continue
		}
		ra := r.RemoteAddr
		if !ra.Addr().IsLoopback() {
			continue
		}
		if destPort > 0 && int(ra.Port()) != destPort {
			continue
		}
		if r.OwningPID == 0 {
			return "", 0
		}
		return loopbackProcName(r.OwningPID), int(r.OwningPID)
	}
	return "", 0
}

func loopbackProcName(pid uint32) string {
	snap, err := processSnapshotFn()
	if err != nil {
		return ""
	}
	for _, ps := range snap {
		if ps.PID == pid {
			return ps.Name
		}
	}
	return ""
}

// enrichInboundProcessNames fills ProcessName via a single winproc.Snapshot,
// mirroring enrichWithProcessNames for Port. Modifies conns in place; snapshot
// errors are swallowed (callers still get peer/port/PID without attribution).
func enrichInboundProcessNames(conns []InboundConn) {
	pids := make(map[uint32]bool, len(conns))
	for _, c := range conns {
		if c.PID > 0 {
			pids[uint32(c.PID)] = true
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
	for i := range conns {
		if conns[i].PID > 0 {
			conns[i].ProcessName = names[uint32(conns[i].PID)]
		}
	}
}
