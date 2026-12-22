// Package tunprobe answers a question no other probe in the pilot asks: is the
// TCP plane of sing-box's own TUN alive?
//
// The failure it exists for (B133, first seen 2026-07-27, still reproducing
// 2026-08-09) is silent by construction. Every TCP connection entering
// singbox-master-tun hangs in SynSent until it times out, while UDP through the
// same TUN keeps working — DNS resolves, QUIC flows, clash-api shows live UDP
// sessions. Nothing in the pilot notices: sing-box is up, its clash-api answers,
// its HTTP inbound serves CONNECT in under a second, the guards see a healthy
// process. Only an application that dials TCP without a local proxy is affected,
// and its symptom ("ssh hangs", "git clone hangs") points anywhere but here.
//
// # Why the target is the TUN's own peer address on port 53
//
// The generated routing table contains a rule that hijacks port 53 arriving on
// the TUN inbound and answers it INSIDE sing-box, with no outbound involved:
//
//	{ inbound: tun-in, port: 53 } -> dns-out
//
// So a packet to <tun-peer>:53 exercises exactly the segment under test — host
// stack, TUN redirect, sing-box inbound — and nothing beyond it. No exit node, no
// upstream, no underlay. A refusal therefore cannot be blamed on a proxy that
// is having a bad day, which is precisely the confusion that made the original
// incident expensive to diagnose.
//
// # The UDP leg is not redundant
//
// It carries two jobs. It establishes the contrast that makes the finding
// meaningful ("UDP alive, TCP dead" is a plane failure; "both dead" is just a
// tunnel that is down, which every other check already reports). And it
// validates the target: if the operator patched the TUN address, or the TUN is
// gone, the peer we derived answers nothing at all — both legs fail and this
// package deliberately says nothing rather than raising a WARN about an address
// that was never right.
//
// # Relation to the "probe must not travel the path it measures" rule
//
// .claude/rules/guards-recovery.md forbids probes that ride the path they are
// judging, because sing-box answering a hijacked DNS query made two guards
// permanently blind (B112). This probe inverts that case on purpose: the
// hijacker IS the subject. The answer is not evidence about a DNS server behind
// the tunnel — there is no server, and this package never claims otherwise —
// it is evidence that packets reach sing-box through the TUN at all.
package tunprobe

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"singbox-watchdog/internal/dnsprobe"
)

// DefaultTimeout bounds each leg. A dead TCP plane costs exactly this much per
// doctor run, so it is kept short: the failure mode is a SYN that is never
// answered, and no amount of extra waiting changes that verdict. A healthy
// in-process hijack answers in single-digit milliseconds.
const DefaultTimeout = 1500 * time.Millisecond

// TCP failure classes. Refused and TimedOut are kept apart because they mean
// opposite things here: a RST proves the host stack reached something that said
// no, while silence is the B133 signature — the SYN vanished between the stack
// and sing-box.
const (
	CauseRefused = "tcp-refused"
	CauseTimeout = "tcp-timeout"
	CauseError   = "tcp-error"
)

// wsaeconnrefused is WSAECONNREFUSED. Windows reports a refused connect as this
// raw winsock errno, and syscall.ECONNREFUSED there is a different, invented
// value — so both are checked (same reasoning as internal/process.port_probe).
const wsaeconnrefused = syscall.Errno(10061)

// Result is one round of the two-leg probe against the same address and port.
type Result struct {
	Peer  string // the TUN peer address probed, e.g. "172.19.0.2"
	UDPOK bool   // a well-formed DNS reply came back over UDP:53
	TCPOK bool   // a TCP connection to :53 was established
	Cause string // one of the Cause* classes; "" when TCP connected
	Err   string // short underlying error; "" when TCP connected
	At    time.Time
}

// TCPPlaneDead reports the one pattern the rest of the pilot is blind to: the
// TUN is demonstrably alive (it answered UDP in-process) yet TCP through it does
// not complete. Both-dead and both-alive return false — see the package doc for
// why both-dead is deliberately not this package's finding.
func (r Result) TCPPlaneDead() bool { return r.UDPOK && !r.TCPOK }

// Prober performs single-shot TUN-plane probes. Reusable and goroutine-safe;
// both seams are stateless.
type Prober struct {
	Peer    string
	Timeout time.Duration

	// Seams for tests. Defaults: a plain net.Dialer (a proxy-aware dialer would
	// defeat the purpose — the point is to be the app that does NOT use one) and
	// dnsprobe.Query with ifIndex 0, i.e. routed by the table, which is what
	// sends it into the TUN.
	dialTCP  func(ctx context.Context, network, addr string) (net.Conn, error)
	queryUDP func(ctx context.Context, ip string, timeout time.Duration) (bool, error)
}

// NewProber builds a prober with live seams. An empty peer or non-positive
// timeout selects the package defaults.
func NewProber(peer string, timeout time.Duration) *Prober {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	d := &net.Dialer{}
	return &Prober{
		Peer:    peer,
		Timeout: timeout,
		dialTCP: d.DialContext,
		queryUDP: func(ctx context.Context, ip string, t time.Duration) (bool, error) {
			return dnsprobe.Query(ctx, ip, 0, t)
		},
	}
}

// Probe runs both legs concurrently and always returns a populated Result. The
// legs are concurrent so a dead TCP plane does not add its full timeout on top
// of the UDP leg — the whole check stays inside one Timeout budget.
func (p *Prober) Probe(ctx context.Context) Result {
	res := Result{Peer: p.Peer, At: time.Now()}
	if p.Peer == "" {
		res.Cause = CauseError
		res.Err = "no TUN peer address"
		return res
	}
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		uctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		ok, _ := p.queryUDP(uctx, p.Peer, timeout)
		res.UDPOK = ok
	}()

	var (
		tcpErr  error
		tcpConn net.Conn
	)
	go func() {
		defer wg.Done()
		tctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		tcpConn, tcpErr = p.dialTCP(tctx, "tcp4", net.JoinHostPort(p.Peer, "53"))
	}()

	wg.Wait()

	if tcpErr == nil && tcpConn != nil {
		_ = tcpConn.Close()
		res.TCPOK = true
		return res
	}
	res.Cause = classifyTCP(tcpErr)
	res.Err = shortErr(tcpErr)
	return res
}

// classifyTCP maps a failed dial onto the Cause* classes.
func classifyTCP(err error) string {
	switch {
	case err == nil:
		return CauseError
	case errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, wsaeconnrefused):
		return CauseRefused
	case isTimeout(err):
		return CauseTimeout
	default:
		return CauseError
	}
}

func isTimeout(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}

func shortErr(err error) string {
	if err == nil {
		return "no connection and no error"
	}
	const max = 140
	s := err.Error()
	if len(s) > max {
		return s[:max-1] + "…"
	}
	return s
}

// PeerAddress derives the address sing-box answers on from the CIDR assigned to
// the TUN interface, e.g. "172.19.0.1/30" -> "172.19.0.2".
//
// sing-box takes the first address of the block for the adapter itself and the
// host's routes point at the next one as their next hop (verified on this box:
// every route on the TUN carries NextHop 172.19.0.2 while the adapter holds
// 172.19.0.1). Deriving it rather than hardcoding keeps the probe correct if the
// default block is ever moved.
//
// ok=false for a malformed CIDR, for a derived address that leaves the block,
// and for the block's network/broadcast addresses. A wrong-but-plausible result
// is harmless anyway: nothing answers there, both legs fail, and the caller is
// contractually required to stay silent on both-dead.
func PeerAddress(cidr string) (string, bool) {
	ip, network, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", false
	}
	v4 := ip.To4()
	if v4 == nil {
		return "", false
	}
	peer := make(net.IP, len(v4))
	copy(peer, v4)
	peer[3]++
	if peer[3] == 0 { // wrapped the last octet; not a case the TUN block hits
		return "", false
	}
	if !network.Contains(peer) {
		return "", false
	}
	ones, bits := network.Mask.Size()
	if bits-ones >= 2 { // /31 and /32 have no network/broadcast to avoid
		if peer.Equal(network.IP.To4()) || isBroadcast(peer, network) {
			return "", false
		}
	}
	return peer.String(), true
}

// isBroadcast reports whether ip is the all-ones address of network.
func isBroadcast(ip net.IP, network *net.IPNet) bool {
	base := network.IP.To4()
	mask := net.IP(network.Mask).To4()
	if base == nil || mask == nil {
		return false
	}
	bcast := make(net.IP, 4)
	for i := 0; i < 4; i++ {
		bcast[i] = base[i] | ^mask[i]
	}
	return ip.Equal(bcast)
}
