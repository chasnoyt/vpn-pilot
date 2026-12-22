// Package dnsprobe builds the shared UDP DNS reachability probe used by
// tunnelhealth and dnscleanup.
//
// B16 lesson — probe the service with its real protocol: internal DNS
// servers almost always listen on UDP:53 only. A TCP:53 probe gets an
// instant RST from a perfectly healthy server, which read as "zombie
// tunnel" and triggered recovery loops that broke working tunnels.
//
// B112 lesson — validate the probe CHANNEL before trusting the probe.
// sing-box's TUN hijacks port 53 for every destination (route rule
// inbound=tun-in + port 53 → outbound=dns), so while the tunnel is up a
// UDP:53 query sent from this host is answered by sing-box itself, no
// matter what address it was sent to. Measured 2026-07-13 with exactly
// the Command() payload below: 192.168.99.99, 172.16.99.99 and
// 10.255.255.254 — private addresses with no DNS server on them — all
// returned "ok". Every reachability check built on this probe therefore
// read "reachable" unconditionally, which quietly disabled tunnelhealth's
// zombie detection and dnscleanup's stale-DNS gate.
//
// The probe channel sits inside the system it is measuring. Use
// ChannelHijacked to find out whether the channel is lying, and report
// Indeterminate rather than a verdict you cannot support.
package dnsprobe

import (
	"context"
	"fmt"
	"strings"
	"time"

	"singbox-watchdog/internal/psquote"
)

// CanaryIP is an address that can never host a DNS server: TEST-NET-1
// (RFC 5737), reserved for documentation and never routed to a real host.
// If it answers a DNS query, the answer did not come from it.
const CanaryIP = "192.0.2.1"

// Verdict is the tri-state answer to "can this host reach its internal DNS?".
// The third state is the whole point: "I cannot tell" is a distinct, honest
// answer, and it is the one to give when the probe channel is compromised.
// Collapsing it into Reachable is what made the guards look permanently green.
type Verdict int

const (
	// Unreachable — every private DNS target was probed and none answered.
	Unreachable Verdict = iota
	// Reachable — at least one private DNS target answered, and the canary
	// stayed silent, so the answer can be believed.
	Reachable
	// Indeterminate — either there was nothing meaningful to probe, or the
	// probe channel itself is answering for every destination. No guard may
	// take action on this verdict.
	Indeterminate
)

func (v Verdict) String() string {
	switch v {
	case Unreachable:
		return "unreachable"
	case Reachable:
		return "reachable"
	default:
		return "indeterminate"
	}
}

// RunFn is the PowerShell shell-out seam, matching the runPSFn field that the
// guard packages already carry.
type RunFn func(ctx context.Context, command string) (string, error)

// ChannelHijacked reports whether UDP:53 is being answered for EVERY
// destination — i.e. whether a positive probe result means anything at all.
//
// Call it only to validate a POSITIVE result. When no target answered there is
// nothing to validate: a hijacker would have answered.
func ChannelHijacked(ctx context.Context, run RunFn, timeout time.Duration) bool {
	out, err := run(ctx, Command(CanaryIP, timeout))
	return Answered(out, err)
}

// Command returns a PowerShell one-liner that sends a minimal RFC 1035 DNS
// query over UDP:53 to ip and prints "ok" when a well-formed reply arrives
// within timeout, "no" otherwise.
//
// Query bytes (17): id=0x1234, flags=0x0100 (standard query, RD=1),
// QDCOUNT=1, root QNAME ".", QTYPE=A, QCLASS=IN. Any reply with at least the
// 12-byte DNS header counts as an answer — we test reachability, not
// resolution correctness.
func Command(ip string, timeout time.Duration) string {
	return fmt.Sprintf(
		"$u=New-Object Net.Sockets.UdpClient; "+
			"$u.Client.ReceiveTimeout=%d; "+
			"$ok=$false; "+
			"try{"+
			"$u.Connect('%s',53); "+
			"$q=[byte[]](0x12,0x34,0x01,0x00,0x00,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x01,0x00,0x01); "+
			"[void]$u.Send($q,$q.Length); "+
			"$ep=New-Object Net.IPEndPoint([Net.IPAddress]::Any,0); "+
			"$r=$u.Receive([ref]$ep); "+
			"if($r.Length -ge 12){$ok=$true}"+
			"}catch{}"+
			"finally{$u.Close()}; "+
			"if($ok){'ok'}else{'no'}",
		int(timeout/time.Millisecond),
		psquote.Escape(ip))
}

// Answered reports whether a probe invocation result means the DNS server
// replied.
func Answered(out string, err error) bool {
	return err == nil && strings.Contains(strings.ToLower(out), "ok")
}
