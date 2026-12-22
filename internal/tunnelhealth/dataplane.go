package tunnelhealth

// Data-plane verdict of a tunnel client: the layer above "adapter Up".
//
// 2026-11-02: a Cisco session kept its adapter Up for 8 hours while not one
// packet entered the tunnel — the virtual gateway (10.x.y.1) stopped answering
// ARP, the agent kept its keepalives and rekeys going, and the pilot showed the
// client green because "Up" was the adapter state and the only data-plane
// probe ran once, 15 s after LinkUp. A neighbor flush did not help; a session
// drop + connect did. This file is that diagnosis turned into an algorithm:
//
//   - three INDEPENDENT signals, every one pinned to the client's adapter so
//     none of them can be answered by sing-box's TUN:
//       dns — UDP:53 to the adapter's private DNS (dnsprobe.Query, B112);
//       gw  — active ARP for the adapter's own next hop (the driver's answer);
//       tcp — a SYN to the last destination sing-box failed to reach through
//             this client (only when a trigger supplied one);
//   - any end-to-end answer (dns or tcp) = ok; two or more silent = dead;
//     exactly one silent = suspect (alert only — B16: one signal is noise);
//   - dead must hold over two probes before anything acts;
//   - recovery is the client's own reconnect (activator.Reconnecter), at most
//     once per recoverCooldown and recoverMaxPerHour per hour, counted in a
//     budget that a LinkDown/LinkUp never resets (B16 lesson 4: the recovery's
//     own events must not refill its budget).

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"singbox-watchdog/internal/dnsprobe"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/winnet"
)

var (
	// confirmDelay separates the probe that first saw a dead data plane from
	// the one that confirms it.
	confirmDelay = 20 * time.Second
	// triggerDebounce bounds trigger-driven probes per adapter: a dead tunnel
	// produces a failure per connection attempt, the verdict needs one probe.
	triggerDebounce = 30 * time.Second
)

const (
	// targetTTL is how long a failed destination stays the tcp signal's target.
	targetTTL = 15 * time.Minute
	// gwTimeout bounds one ARP resolution (the stack retransmits ~3 s).
	gwTimeout = 4 * time.Second
	// tcpTimeout bounds the pinned SYN.
	tcpTimeout = 3 * time.Second

	recoverCooldown   = 10 * time.Minute
	recoverMaxPerHour = 3
	// recoveredWindow: a healthy verdict within this long after an automatic
	// reconnect is logged as the reconnect's success.
	recoveredWindow = 5 * time.Minute
)

type sigState int

const (
	sigNA sigState = iota // not applicable / no claim
	sigOK
	sigFail
)

type signal struct {
	state  sigState
	detail string
}

// dataResult is one probe round.
type dataResult struct {
	verdict    string // events.TunnelData*
	dns        signal
	gw         signal
	tcp        signal
	dnsVerdict dnsprobe.Verdict
	dnsTargets []string
	// noClaim: the probe could not run at all (offline, adapter invisible or
	// down) — nothing about the data plane is known.
	noClaim bool
	linkUp  bool
}

func (r dataResult) signals() string {
	parts := []string{}
	for _, s := range []signal{r.gw, r.dns, r.tcp} {
		if s.state != sigNA && s.detail != "" {
			parts = append(parts, s.detail)
		}
	}
	return strings.Join(parts, " · ")
}

// classify turns the three signals into a verdict. An end-to-end answer
// outranks everything; silence needs two independent witnesses to be called
// dead.
func classify(dns, gw, tcp signal) string {
	if dns.state == sigOK || tcp.state == sigOK {
		return events.TunnelDataOK
	}
	fails := 0
	for _, s := range []signal{dns, gw, tcp} {
		if s.state == sigFail {
			fails++
		}
	}
	switch {
	case fails >= 2:
		return events.TunnelDataDead
	case fails == 1:
		return events.TunnelDataSuspect
	case gw.state == sigOK:
		return events.TunnelDataOK
	}
	return events.TunnelDataUnknown
}

// measure runs the signals for one Up adapter. DNS first: an answer settles
// it, and the gw resolution (which refreshes the neighbor entry) never runs on
// a healthy tunnel.
func (g *Guard) measure(ctx context.Context, c TunnelClient, ifIndex int, dns []string) dataResult {
	r := dataResult{linkUp: true, dnsTargets: privateTargets(dns)}
	if len(r.dnsTargets) > 0 {
		r.dnsVerdict = g.dnsVerdict(ctx, ifIndex, dns)
		switch r.dnsVerdict {
		case dnsprobe.Reachable:
			r.dns = signal{sigOK, "dns " + strings.Join(r.dnsTargets, ",") + " answered"}
		case dnsprobe.Unreachable:
			r.dns = signal{sigFail, "dns " + strings.Join(r.dnsTargets, ",") + " silent"}
		}
	} else {
		r.dnsVerdict = dnsprobe.Indeterminate
	}
	if r.dns.state != sigOK {
		if g.gwFn != nil {
			r.gw = g.gwFn(ctx, ifIndex)
		}
		if target, ok := g.target(c.Adapter); ok && g.tcpFn != nil {
			r.tcp = g.tcpFn(ctx, target, ifIndex)
		}
	}
	r.verdict = classify(r.dns, r.gw, r.tcp)
	return r
}

func privateTargets(dns []string) []string {
	var out []string
	for _, ip := range dns {
		ip = strings.TrimSpace(ip)
		if isPrivateIPv4(ip) {
			out = append(out, ip)
		}
	}
	return out
}

// nativeGateway is the production gw signal: ARP for the adapter's own next
// hop. A Cisco virtual adapter answers for its virtual gateway itself while
// the agent passes traffic (00-11-22-33-44-55) and stays silent when the data
// path is stuck.
func nativeGateway(ctx context.Context, ifIndex int) signal {
	routes, err := winnet.IPForwardTable()
	if err != nil {
		return signal{}
	}
	gw, ok := winnet.InterfaceGatewayV4(routes, uint32(ifIndex))
	if !ok {
		return signal{} // on-link-only adapter: nothing to ask
	}
	type res struct {
		n   winnet.Neighbor
		err error
	}
	ch := make(chan res, 1)
	go func() {
		n, err := winnet.ResolveNeighbor(uint32(ifIndex), gw)
		ch <- res{n, err}
	}()
	select {
	case <-ctx.Done():
		return signal{}
	case <-time.After(gwTimeout):
		return signal{sigFail, fmt.Sprintf("gw %s no ARP reply (timeout)", gw)}
	case r := <-ch:
		return gatewaySignal(gw, r.n, r.err)
	}
}

// gatewaySignal reads one ResolveIpNetEntry2 outcome. Only "the neighbor did
// not answer" is a failure; an API error that says nothing about the neighbor
// (bad parameter, access) is no claim.
func gatewaySignal(gw netip.Addr, n winnet.Neighbor, err error) signal {
	if err == nil && n.Resolved() {
		return signal{sigOK, fmt.Sprintf("gw %s %s", gw, n.MAC)}
	}
	var errno syscall.Errno
	if err == nil || (errors.As(err, &errno) && neighborSilentErrno(errno)) {
		return signal{sigFail, fmt.Sprintf("gw %s no ARP reply (%s)", gw, n.State)}
	}
	return signal{}
}

func neighborSilentErrno(e syscall.Errno) bool {
	switch e {
	case 67, // ERROR_BAD_NET_NAME: the documented "neighbor unreachable"
		1231, // ERROR_NETWORK_UNREACHABLE
		1232: // ERROR_HOST_UNREACHABLE
		return true
	}
	return false
}

// nativeTCP is the production tcp signal: a SYN pinned to the adapter. An
// answer (handshake or reset) is ok; a timeout is silence; "no route through
// this adapter" is no claim — the destination is not this tunnel's to judge.
func nativeTCP(ctx context.Context, hostport string, ifIndex int) signal {
	ok, err := dnsprobe.TCPAnswered(ctx, hostport, uint32(ifIndex), tcpTimeout)
	return tcpSignal(hostport, ok, err)
}

func tcpSignal(hostport string, ok bool, err error) signal {
	if ok {
		return signal{sigOK, "tcp " + hostport + " answered"}
	}
	if errors.Is(err, syscall.Errno(10051)) || errors.Is(err, syscall.ENETUNREACH) {
		return signal{}
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return signal{sigFail, "tcp " + hostport + " silent"}
	}
	if err != nil && strings.Contains(err.Error(), "address literal") {
		return signal{}
	}
	if err != nil && errors.Is(err, context.Canceled) {
		return signal{}
	}
	return signal{sigFail, "tcp " + hostport + " failed"}
}

// ---- triggers ----

// NoteEgressFailure is the in-band trigger: sing-box failed to reach a
// destination it routed through client. A timeout through a tunnel client is
// the moment its data plane is worth a look — the user just hit it. Called on
// the sing-box log pipeline's goroutine: never blocks.
func (g *Guard) NoteEgressFailure(client, host, cause string) {
	switch cause {
	case "timeout", "other":
	default:
		return // refused = the host answered; underlay-down = the client's own row says it
	}
	g.trigMu.Lock()
	adapter, ok := g.byName[client]
	ch := g.triggers[adapter]
	if ok {
		if hp, isAddr := tcpTarget(host); isAddr {
			g.targets[adapter] = targetNote{hostport: hp, at: g.nowFn()}
		}
	}
	g.trigMu.Unlock()
	if !ok || ch == nil {
		return
	}
	select {
	case ch <- struct{}{}:
	default:
	}
}

type targetNote struct {
	hostport string
	at       time.Time
}

// tcpTarget accepts "ip:port" only: a name would have to be resolved, and the
// system resolver is sing-box.
func tcpTarget(host string) (string, bool) {
	h, p, err := net.SplitHostPort(host)
	if err != nil || p == "" {
		return "", false
	}
	ip, err := netip.ParseAddr(h)
	if err != nil || !ip.Is4() || ip.IsLoopback() || ip.IsUnspecified() {
		return "", false
	}
	return host, true
}

func (g *Guard) target(adapter string) (string, bool) {
	g.trigMu.Lock()
	defer g.trigMu.Unlock()
	t, ok := g.targets[adapter]
	if !ok || g.nowFn().Sub(t.at) > targetTTL {
		return "", false
	}
	return t.hostport, true
}

// register rebuilds the name → adapter map and the per-adapter trigger
// channels for the client set Start was handed.
func (g *Guard) register(clients []TunnelClient) map[string]chan struct{} {
	g.trigMu.Lock()
	defer g.trigMu.Unlock()
	g.byName = map[string]string{}
	g.triggers = map[string]chan struct{}{}
	if g.targets == nil {
		g.targets = map[string]targetNote{}
	}
	for _, c := range clients {
		ch := make(chan struct{}, 1)
		g.triggers[c.Adapter] = ch
		g.byName[c.Name] = c.Adapter
		for _, alias := range c.Aliases {
			g.byName[alias] = c.Adapter
		}
	}
	return g.triggers
}

// ---- snapshot ----

// publish hands the verdict to the TUI for the client and every alias sharing
// its adapter.
func (g *Guard) publish(c TunnelClient, r dataResult) {
	st := g.state(c.Name)
	now := g.nowFn()
	g.recMu.Lock()
	if st.verdict != r.verdict || st.since.IsZero() {
		st.verdict, st.since = r.verdict, now
	}
	stat := events.TunnelDataStat{
		Adapter:  c.Adapter,
		Verdict:  r.verdict,
		Signals:  r.signals(),
		Recovery: st.recoveryNote,
		Since:    st.since,
		At:       now,
	}
	g.recMu.Unlock()
	if !r.linkUp {
		stat.Signals = "link down"
	}
	g.emitData(c, stat)
}

func (g *Guard) emitData(c TunnelClient, stat events.TunnelDataStat) {
	if g.dataSink == nil {
		return
	}
	for _, name := range append([]string{c.Name}, c.Aliases...) {
		s := stat
		s.Client = name
		g.dataSink(s)
	}
}

// ---- recovery ----

// tryRecover asks the client's activator for a reconnect when policy allows.
// Returns true when a reconnect was requested.
func (g *Guard) tryRecover(bus *events.Bus, c TunnelClient, r dataResult) bool {
	if g.recoverMode != recoverReconnect || g.recoverFn == nil {
		return false
	}
	if !c.CanReconnect {
		return false
	}
	now := g.nowFn()
	st := g.state(c.Name)
	g.recMu.Lock()
	kept := st.attempts[:0]
	for _, at := range st.attempts {
		if now.Sub(at) < time.Hour {
			kept = append(kept, at)
		}
	}
	st.attempts = kept
	if len(st.attempts) >= recoverMaxPerHour {
		first := !st.pausedLogged
		st.pausedLogged = true
		st.recoveryNote = fmt.Sprintf("auto reconnect paused (%d in the last hour)", len(st.attempts))
		g.recMu.Unlock()
		if first {
			g.log(LevelError, fmt.Sprintf("%s: client=%s data plane still dead after %d automatic reconnects in the last hour — pausing automatic reconnects; reconnect it manually",
				logPrefix, c.Name, recoverMaxPerHour))
			g.emitExhaustedAlert(bus, c, r)
		}
		return false
	}
	if n := len(st.attempts); n > 0 && now.Sub(st.attempts[n-1]) < recoverCooldown {
		g.recMu.Unlock()
		return false
	}
	st.attempts = append(st.attempts, now)
	st.pausedLogged = false
	attempt := len(st.attempts)
	st.lastRecoverAt = now
	st.recoveryNote = fmt.Sprintf("auto reconnect %d/%d at %s", attempt, recoverMaxPerHour, now.Format("15:04"))
	g.recMu.Unlock()

	reason := fmt.Sprintf("tunnel-health: data plane dead (%s)", r.signals())
	g.log(LevelWarn, fmt.Sprintf("%s: client=%s adapter=%q data plane DEAD (%s) — reconnecting (automatic %d/%d this hour)",
		logPrefix, c.Name, c.Adapter, r.signals(), attempt, recoverMaxPerHour))
	g.publish(c, dataResult{verdict: events.TunnelDataRecovering, gw: r.gw, dns: r.dns, tcp: r.tcp, linkUp: true})
	g.recoverFn(c.Name, reason)
	return true
}

// noteRecovered logs the success of an automatic reconnect once the data
// plane answers again.
func (g *Guard) noteRecovered(c TunnelClient) {
	now := g.nowFn()
	st := g.state(c.Name)
	g.recMu.Lock()
	at := st.lastRecoverAt
	if !at.IsZero() && now.Sub(at) <= recoveredWindow {
		st.lastRecoverAt = time.Time{}
		st.recoveryNote = fmt.Sprintf("recovered by auto reconnect at %s", at.Format("15:04"))
		g.recMu.Unlock()
		g.log(LevelInfo, fmt.Sprintf("%s: client=%s data plane answers again %s after the automatic reconnect",
			logPrefix, c.Name, now.Sub(at).Round(time.Second)))
		return
	}
	g.recMu.Unlock()
}

func (g *Guard) emitExhaustedAlert(bus *events.Bus, c TunnelClient, r dataResult) {
	if bus == nil {
		return
	}
	select {
	case bus.Events <- events.Event{
		Kind: events.RuntimeAlert,
		At:   g.nowFn(),
		RuntimeAlert: events.ConfigFinding{
			Level:      events.SevError,
			Field:      fmt.Sprintf("%s:%s", alertField, c.Name),
			Message:    fmt.Sprintf("tunnel %q stays dead after %d automatic reconnects in an hour (%s)", c.Name, recoverMaxPerHour, r.signals()),
			Suggestion: manualHintForKind(c.Kind),
			Client:     c.Name,
		},
	}:
	default:
	}
}
