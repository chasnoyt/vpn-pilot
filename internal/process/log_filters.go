package process

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/wirefp"
)

const (
	packetLogAggregateInterval      = 5 * time.Second
	proxyTransportCorrelationWindow = 10 * time.Second

	// connectionForciblyClosedAggregateInterval gates B87 aggregation of
	// sing-box ERROR lines like:
	//   "connection upload closed: raw-read tcp 127.0.0.1:18080->127.0.0.1:64127:
	//    An existing connection was forcibly closed by the remote host."   (WSAECONNRESET)
	//   "connection download closed: raw read: An established connection was
	//    aborted by the software in your host machine."                    (WSAECONNABORTED)
	// Both are the Windows teardown of an established inbound socket whenever an
	// HTTP/HTTPS client (browser tab, MCP server, keep-alive pool) drops a
	// previously-pooled socket — reset by the remote, or aborted locally. It is
	// NOT a sing-box fault — sing-box merely observes the close and reports it.
	// Pre-B87 these lines accounted for ~5 ERROR / minute of pure noise. We drop
	// them and emit a single INFO summary every 30 s.
	connectionForciblyClosedAggregateInterval = 30 * time.Second

	// telegramHTTPProbeAggregateInterval gates the B150 rollup. The stream is
	// sparse (bursts of 1-6 lines every few minutes), so the 30 s cadence above
	// would print one summary per burst; ten minutes keeps the count and drops
	// the drumbeat.
	telegramHTTPProbeAggregateInterval = 10 * time.Minute

	// socks5UpstreamRejectWindow / Threshold gate the B73 burst-detect
	// RuntimeAlert. A single `socks5: request rejected, code=N` line from
	// sing-box is uninformative noise (clients open and close upstream socks5
	// requests all the time); a *burst* (≥10 within 5 min) means the underlay
	// proxy client is rejecting upstream connections to its remote endpoint.
	// Strictly alert-only per CLAUDE.md auto-recovery rule (B16 lesson:
	// "wrong detection × active recovery >> no recovery"). NO active recovery —
	// the alert tells the user to check the underlay's tunnel/endpoint health;
	// vpn-pilot does not stop or restart the client on its own.
	socks5UpstreamRejectWindow    = 5 * time.Minute
	socks5UpstreamRejectThreshold = 10

	// proxyHandshakeWindow is how long an inbound handshake-mismatch source
	// (a peer that spoke the wrong protocol to a pilot inbound) stays in the
	// "Proxy handshake errors" tally before it ages out. The tally feeds the
	// System proxy tab panel via ProxyHandshakeChecked snapshots.
	proxyHandshakeWindow = 10 * time.Minute

	// egressFailureWindow is how long a destination host that failed to egress
	// (underlay hop down, dial timeout, refused) stays in the "Recent egress
	// failures" tally before it ages out. The tally feeds the Connections-tab
	// panel and the Dashboard egress-health line via EgressFailureChecked.
	egressFailureWindow = 10 * time.Minute

	// maxEgressFailureHosts bounds that tally: names are chosen by whoever asks,
	// so a resolver storm could otherwise grow it for the whole window.
	maxEgressFailureHosts = 512

	// snapshotMinInterval is the shortest pause between two snapshots of one tally.
	snapshotMinInterval = 500 * time.Millisecond
)

type logFilterAction int

const (
	logFilterContinue logFilterAction = iota
	logFilterForward
	logFilterDrop
)

type logFilter interface {
	Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction
	Flush(ctx *logFilterContext, now time.Time)
}

type logFilterContext struct {
	log                   zerolog.Logger
	bus                   *events.Bus
	source                events.Source
	client                string
	emitRuntimeAlert      func(time.Time, events.ConfigFinding)
	proxyTransitionActive func(client string, now time.Time) bool
	onUpstreamReject      func(client string, at time.Time)
	onUnderlayFlowFailure func(client string, uptimeSec int64, at time.Time)
	onEgressFailure       func(EgressFailure)
	proxyActivityByID     map[string]proxyActivity
	wakeIn                func(time.Duration) // calls sendPending later; nil without a pipeline
}

// noteUpstreamReject forwards one attributed rejection to the correlation sink
// (proxyhealth). nil-safe: the sink is absent in tests and non-sing-box runners.
func (ctx *logFilterContext) noteUpstreamReject(client string, at time.Time) {
	if ctx == nil || ctx.onUpstreamReject == nil {
		return
	}
	ctx.onUpstreamReject(client, at)
}

// noteUnderlayFlowFailure forwards one attributed upstream flow failure to
// the fail-closed early-arm sink. nil-safe like its sibling above.
func (ctx *logFilterContext) noteUnderlayFlowFailure(client string, uptimeSec int64, at time.Time) {
	if ctx == nil || ctx.onUnderlayFlowFailure == nil {
		return
	}
	ctx.onUnderlayFlowFailure(client, uptimeSec, at)
}

// ruleSetReloadFailRe matches sing-box's report that a changed local rule-set
// file could not be opened. Parse errors are left out on purpose: re-reading
// the same bytes would fail the same way.
var ruleSetReloadFailRe = regexp.MustCompile(`router: reload rule-set (\S+): open `)

// ruleSetReloadFailureFilter observes that line; it is still forwarded.
type ruleSetReloadFailureFilter struct{ report func(tag string) }

func (f ruleSetReloadFailureFilter) Handle(ctx *logFilterContext, msg string, _ time.Time) logFilterAction {
	if f.report != nil && ctx.source == events.SrcSingBox {
		if m := ruleSetReloadFailRe.FindStringSubmatch(ansiSGRRe.ReplaceAllString(msg, "")); m != nil {
			f.report(m[1])
		}
	}
	return logFilterContinue
}

func (f ruleSetReloadFailureFilter) Flush(*logFilterContext, time.Time) {}

// pendingSender is a filter that may hold back a snapshot for a moment.
type pendingSender interface {
	sendPending(ctx *logFilterContext, now time.Time, final bool)
}

// snapshotPacer publishes a tally's snapshots at a bounded rate. An outage brings
// hundreds of failure lines a second; copying the whole tally for each cost ~5 ms
// at 1000 hosts and crowded the queue the other events share. The first change
// goes out at once, later ones are folded into one snapshot per interval.
type snapshotPacer struct {
	last    time.Time
	pending bool
}

func (p *snapshotPacer) changed(ctx *logFilterContext, now time.Time, build func() events.Event) {
	p.pending = true
	p.send(ctx, now, false, build)
}

// send publishes the pending snapshot, if any and if due; final ignores the
// interval. What could not go out stays pending and is tried again by the timer,
// so the last lines before a silence are not lost.
func (p *snapshotPacer) send(ctx *logFilterContext, now time.Time, final bool, build func() events.Event) {
	if !p.pending || ctx == nil || ctx.bus == nil {
		return
	}
	wait := snapshotMinInterval
	if since := now.Sub(p.last); final || p.last.IsZero() || since < 0 || since >= snapshotMinInterval {
		p.last = now
		if len(ctx.bus.Events) < cap(ctx.bus.Events) { // do not build one for a full queue
			select {
			case ctx.bus.Events <- build():
				p.pending = false
				return
			default:
			}
		}
	} else {
		wait -= since
	}
	if ctx.wakeIn != nil {
		ctx.wakeIn(wait)
	}
}

type logFilterPipeline struct {
	mu      sync.Mutex // the pipe reader against the wake timer
	ctx     logFilterContext
	filters []logFilter
	armed   bool
	closed  bool
}

func newLogFilterPipeline(
	spec RunnerSpec,
	bus *events.Bus,
	log zerolog.Logger,
	stopping func() bool,
	emitRuntimeAlert func(time.Time, events.ConfigFinding),
) *logFilterPipeline {
	p := &logFilterPipeline{
		ctx: logFilterContext{
			log:                   log,
			bus:                   bus,
			source:                spec.Source,
			client:                spec.Client,
			emitRuntimeAlert:      emitRuntimeAlert,
			proxyTransitionActive: spec.ProxyTransitionActive,
			onUpstreamReject:      spec.OnUpstreamReject,
			onUnderlayFlowFailure: spec.OnUnderlayFlowFailure,
			onEgressFailure:       spec.OnEgressFailure,
			proxyActivityByID:     map[string]proxyActivity{},
		},
		filters: []logFilter{
			shutdownDNSCancelFilter{stopping: stopping},
			ruleSetReloadFailureFilter{report: spec.OnRuleSetReloadFailure},
			newPacketLogFilter(spec.PacketLogPolicy),
			// B87 — drop client-side RST log spam BEFORE the DNS / proxy-failure
			// filters get a chance to look at it. These lines never carry
			// actionable information (the client just closed a pooled socket),
			// so aggregating them as a single INFO every 30 s is strictly an
			// improvement.
			newConnectionForciblyClosedLogFilter(),
			// B150 — fold Telegram's failed HTTP-transport probes on a local
			// http/mixed inbound into one INFO plus counted rollups. Narrow by
			// design (loopback peer, POST /api, Telegram address); no later
			// filter owns this line, so without it every probe is a raw ERROR.
			newTelegramHTTPProbeLogFilter(),
			// B74 — reword the dead-loopback-DNS boot noise (svchost TCP-fallback
			// to 127.0.0.1:53 where only ICS's UDP listener exists) from ERROR to
			// one explanatory INFO. Before the DNS/proxy-failure filters: none of
			// them own this line (port 53 maps to no proxy client), so without
			// this it falls through and is forwarded as a raw ERROR.
			newDeadLoopbackDNSLogFilter(),
			newDNSLogFilter(spec.DNSLogPolicy),
			// B73 burst-detect must observe the raw `socks5: request rejected`
			// line before the DNS / local-proxy filters summarise or drop it.
			// It returns logFilterContinue, so the existing pipeline keeps
			// running normally.
			newSocks5UpstreamRejectLogFilter(spec.ProxyClientsByPort),
			// Observe-only egress-failure tally. MUST run before
			// newMappedLocalProxyFailureLogFilter so it sees the
			// `dns: exchange failed for <host>: dial tcp 127.0.0.1:<port> refused`
			// lines (which carry the recognisable destination host) before that
			// named-client filter consumes them. Returns logFilterContinue, so the
			// existing pipeline keeps summarising/forwarding as before.
			newEgressFailureTallyLogFilter(spec.ProxyClientsByPort).withOwner(spec.EgressOwner),
			newMappedLocalProxyFailureLogFilter(spec.ProxyClientsByPort),
			newDNSFailureLogFilter(),
			newMalformedDNSPacketLogFilter(),
			// Reword sing-box outbound dial failures (destination unreachable /
			// underlay tunnel gone / port closed) into plain-language WARN lines
			// plus a per-reason rollup, so they no longer read as a sing-box
			// fault. MUST run after newMappedLocalProxyFailureLogFilter so the
			// 127.0.0.1 refused case stays owned by that named-client filter.
			newOutboundDialFailureLogFilter(),
			// Reword "malformed request" inbound lines (a client spoke the wrong
			// protocol, e.g. SOCKS5 to the http-bridge :18080) into a readable
			// WARN that names the protocol via wirefp, instead of an opaque
			// escaped byte dump. Last: it only matches that specific line.
			newMalformedInboundLogFilter(spec.ResolvePeerProcess),
		},
	}
	p.ctx.wakeIn = p.wakeIn
	return p
}

// wakeIn runs with mu held, from a filter. One timer serves all filters: whoever
// is not due yet when it fires asks again.
func (p *logFilterPipeline) wakeIn(d time.Duration) {
	if p.armed || p.closed {
		return
	}
	p.armed = true
	time.AfterFunc(d, func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.armed = false
		if !p.closed {
			p.sendPending(time.Now(), false)
		}
	})
}

func (p *logFilterPipeline) sendPending(now time.Time, final bool) {
	for _, filter := range p.filters {
		if s, ok := filter.(pendingSender); ok {
			s.sendPending(&p.ctx, now, final)
		}
	}
}

func (p *logFilterPipeline) Handle(msg string, lvl events.Level, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, filter := range p.filters {
		switch filter.Handle(&p.ctx, msg, now) {
		case logFilterDrop:
			return
		case logFilterForward:
			p.forward(msg, lvl)
			return
		}
	}
	p.forward(msg, lvl)
}

// Flush ends the pipeline: the pipe was closed, no line follows.
func (p *logFilterPipeline) Flush(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, filter := range p.filters {
		filter.Flush(&p.ctx, now)
	}
	p.sendPending(now, true)
}

func (p *logFilterPipeline) forward(msg string, lvl events.Level) {
	logger.Forward(p.ctx.log, p.ctx.bus, pipedLogLevel(p.ctx.source, lvl, msg), p.ctx.source, p.ctx.client, msg)
}

type shutdownDNSCancelFilter struct {
	stopping func() bool
}

func (f shutdownDNSCancelFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	if f.stopping != nil && f.stopping() && isSingBoxShutdownDNSCancel(ctx.source, msg) {
		return logFilterDrop
	}
	return logFilterContinue
}

func (f shutdownDNSCancelFilter) Flush(ctx *logFilterContext, now time.Time) {}

type packetLogFilter struct {
	policy      string
	suppressed  int
	lastFlushAt time.Time
}

func newPacketLogFilter(policy string) *packetLogFilter {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "aggregate", "drop", "pass":
		return &packetLogFilter{policy: strings.ToLower(strings.TrimSpace(policy))}
	default:
		return &packetLogFilter{policy: "drop"}
	}
}

func (f *packetLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	if ctx.source != events.SrcSingBox || !isSingBoxPacketLog(msg) {
		return logFilterContinue
	}
	switch f.policy {
	case "pass":
		return logFilterContinue
	case "drop":
		return logFilterDrop
	default:
		f.suppressed++
		if f.lastFlushAt.IsZero() {
			f.lastFlushAt = now
		}
		if now.Sub(f.lastFlushAt) >= packetLogAggregateInterval {
			f.flushAt(ctx, now)
		}
		return logFilterDrop
	}
}

func (f *packetLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	f.flushAt(ctx, now)
}

func (f *packetLogFilter) flushAt(ctx *logFilterContext, at time.Time) {
	if f.suppressed == 0 {
		return
	}
	logger.Forward(ctx.log, ctx.bus, events.LvlInfo, ctx.source, ctx.client,
		fmt.Sprintf("suppressed %d sing-box packet connection log lines", f.suppressed))
	f.suppressed = 0
	f.lastFlushAt = at
}

// connectionForciblyClosedLogFilter aggregates sing-box ERROR lines that
// report client-side TCP RST on http-bridge / TUN inbounds. See B87 in
// BACKLOG.md and connectionForciblyClosedAggregateInterval above for the
// rationale: the underlying event is normal HTTP client pool churn, not a
// sing-box fault — emitting one INFO summary every interval instead of N
// ERROR lines is a strict improvement.
type connectionForciblyClosedLogFilter struct {
	suppressed  int
	lastFlushAt time.Time
}

func newConnectionForciblyClosedLogFilter() *connectionForciblyClosedLogFilter {
	return &connectionForciblyClosedLogFilter{}
}

func (f *connectionForciblyClosedLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	if !isSingBoxClientConnectionRST(ctx.source, msg) {
		return logFilterContinue
	}
	f.suppressed++
	if f.lastFlushAt.IsZero() {
		f.lastFlushAt = now
	}
	if now.Sub(f.lastFlushAt) >= connectionForciblyClosedAggregateInterval {
		f.flushAt(ctx, now)
	}
	return logFilterDrop
}

func (f *connectionForciblyClosedLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	f.flushAt(ctx, now)
}

func (f *connectionForciblyClosedLogFilter) flushAt(ctx *logFilterContext, at time.Time) {
	if f.suppressed == 0 {
		return
	}
	logger.Forward(ctx.log, ctx.bus, events.LvlInfo, ctx.source, ctx.client,
		fmt.Sprintf("suppressed %d sing-box client-side connection-close log lines (HTTP client pool churn / browser RST)", f.suppressed))
	f.suppressed = 0
	f.lastFlushAt = at
}

// isSingBoxClientConnectionRST matches the upload/download client-RST close
// pattern. Both directions and both inbound kinds (TUN tcp4 172.19.0.1 and
// http-bridge tcp 127.0.0.1:18080) flow through the same wording, so we
// don't need to peg the inbound tag.
func isSingBoxClientConnectionRST(src events.Source, msg string) bool {
	if src != events.SrcSingBox {
		return false
	}
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	// Benign Windows teardown of an established inbound conn, either direction:
	//   WSAECONNRESET   "...forcibly closed by the remote host"        (remote dropped it)
	//   WSAECONNABORTED "...aborted by the software in your host machine" (local stack/app dropped it)
	// Both are HTTP client pool churn / app-closed-the-socket, not a sing-box
	// fault. The abort variant leaked past the original remote-only gate.
	if isSingBoxLoopbackHTTPClientClose(clean) {
		return true
	}
	if !strings.Contains(clean, "forcibly closed by the remote host") &&
		!strings.Contains(clean, "aborted by the software in your host machine") {
		return false
	}
	return strings.Contains(clean, "connection upload closed") ||
		strings.Contains(clean, "connection download closed")
}

// isSingBoxLoopbackHTTPClientClose matches the second shape of the same
// client-pool churn, seen once browsers point the system proxy at the sing-box
// HTTP inbound (2026-09-14, 127.0.0.1:18083): Chrome opens speculative
// connections to the proxy and closes them without ever sending a request
//
//	inbound/http[http-bridge]: process connection from 127.0.0.1:52636:
//	  read http request: read tcp 127.0.0.1:18083->127.0.0.1:52636: use of closed network connection
//
// and a tab navigating away mid-response gives
//
//	inbound/http[http-bridge]: process connection from 127.0.0.1:52346:
//	  write tcp 127.0.0.1:18083->127.0.0.1:52346: wsasend: An established connection was aborted ...
//
// Gated on the peer being loopback: an HTTP inbound only ever serves local
// clients, and a non-loopback peer would be a configuration surprise worth
// keeping visible.
func isSingBoxLoopbackHTTPClientClose(clean string) bool {
	// http, mixed and socks inbounds all serve local clients only and all word
	// the churn identically. mixed was added 2026-09-15 with the reclaimed
	// underlay port (tag legacy-proxy-in): applications that had cached that
	// address — Telegram above all — now land in the pilot, and Telegram opens
	// and drops whole batches of probe connections (HTTP-transport POSTs to a
	// DC while the real 443 channel is already up). That produced 254 ERROR
	// lines in 20 minutes on a session where Telegram was working perfectly,
	// which is exactly the noise this filter exists to fold away: the churn was
	// always there, it simply used to happen inside the underlay where the
	// pilot could not see it.
	if !strings.Contains(clean, "process connection from 127.0.0.1:") {
		return false
	}
	if !strings.Contains(clean, "inbound/http[") &&
		!strings.Contains(clean, "inbound/mixed[") &&
		!strings.Contains(clean, "inbound/socks[") {
		return false
	}
	return strings.Contains(clean, "use of closed network connection") ||
		strings.HasSuffix(strings.TrimSpace(clean), "read http request: eof") ||
		strings.Contains(clean, "aborted by the software in your host machine") ||
		strings.Contains(clean, "forcibly closed by the remote host") ||
		strings.Contains(clean, "wsasend:") ||
		strings.Contains(clean, "wsarecv:")
}

// telegramHTTPProbeLogFilter folds the B150 noise. Telegram Desktop behind an
// HTTP proxy (here the Windows system proxy, pointed at a pilot http/mixed
// inbound) keeps sending MTProto HTTP-transport requests to its data centres
// while its TCP channel through the same inbound is already up. sing-box
// performs those plain-HTTP requests itself, and each one that ends without a
// complete exchange is reported as
//
//	inbound/mixed[legacy-proxy-in]: process connection from 127.0.0.1:61686:
//	  Post "http://149.154.167.35/api": unexpected EOF
//
// Measured 2026-10-03/04: 117 such ERROR lines in 28 hours, every one aimed at
// a Telegram address, on a session where Telegram held five live flows through
// that inbound.
//
// The gate is deliberately narrower than "any EOF on an inbound": a loopback
// client, a plain-HTTP POST to /api, and a destination that is an IP literal
// inside Telegram's published ranges. Anything else keeps its ERROR. The count
// is kept: the first occurrence becomes one INFO, repeats roll up into
// "suppressed N" summaries.
type telegramHTTPProbeLogFilter struct {
	suppressed  int
	last        string
	lastFlushAt time.Time
}

func newTelegramHTTPProbeLogFilter() *telegramHTTPProbeLogFilter {
	return &telegramHTTPProbeLogFilter{}
}

func (f *telegramHTTPProbeLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	inbound, dc, ok := singBoxTelegramHTTPProbe(ctx.source, msg)
	if !ok {
		return logFilterContinue
	}
	// First occurrence: emit our reworded INFO and drop the raw ERROR line.
	if f.lastFlushAt.IsZero() {
		f.lastFlushAt = now
		logger.Forward(ctx.log, ctx.bus, events.LvlInfo, ctx.source, ctx.client,
			fmt.Sprintf("inbound %s: Telegram HTTP-transport request to %s did not complete (unexpected EOF) - the app probing its data centres, not a pilot fault; repeats are counted (B150)", inbound, dc))
		return logFilterDrop
	}
	f.suppressed++
	f.last = dc + " via " + inbound
	if now.Sub(f.lastFlushAt) >= telegramHTTPProbeAggregateInterval {
		f.flushAt(ctx, now)
	}
	return logFilterDrop
}

func (f *telegramHTTPProbeLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	f.flushAt(ctx, now)
}

func (f *telegramHTTPProbeLogFilter) flushAt(ctx *logFilterContext, at time.Time) {
	if f.suppressed == 0 {
		return
	}
	logger.Forward(ctx.log, ctx.bus, events.LvlInfo, ctx.source, ctx.client,
		fmt.Sprintf("suppressed %d repeated Telegram HTTP-transport request failures (last: %s, B150)", f.suppressed, f.last))
	f.suppressed = 0
	f.last = ""
	f.lastFlushAt = at
}

// telegramHTTPProbeTail is the cheap pre-check for the regexp below.
const telegramHTTPProbeTail = `/api": unexpected EOF`

// telegramHTTPProbeRe captures the inbound (proto[tag]) and the request host of
// a failed plain-HTTP POST to /api from a loopback client. Anchored on the full
// tail, so another method, path or error stays out.
var telegramHTTPProbeRe = regexp.MustCompile(`inbound/((?:http|mixed)\[[^\]]+\]): process connection from 127\.0\.0\.1:\d+: Post "http://([^"/]+)/api": unexpected EOF$`)

// telegramNetworks is Telegram's published address space
// (https://core.telegram.org/resources/cidr.txt, read 2026-10-04).
var telegramNetworks = []netip.Prefix{
	netip.MustParsePrefix("91.108.56.0/22"),
	netip.MustParsePrefix("91.108.4.0/22"),
	netip.MustParsePrefix("91.108.8.0/22"),
	netip.MustParsePrefix("91.108.16.0/22"),
	netip.MustParsePrefix("91.108.12.0/22"),
	netip.MustParsePrefix("149.154.160.0/20"),
	netip.MustParsePrefix("91.105.192.0/23"),
	netip.MustParsePrefix("91.108.20.0/22"),
	netip.MustParsePrefix("185.76.151.0/24"),
	netip.MustParsePrefix("2001:b28:f23d::/48"),
	netip.MustParsePrefix("2001:b28:f23f::/48"),
	netip.MustParsePrefix("2001:67c:4e8::/48"),
	netip.MustParsePrefix("2001:b28:f23c::/48"),
	netip.MustParsePrefix("2a0a:f280::/32"),
}

// singBoxTelegramHTTPProbe matches the B150 line and returns the inbound and
// the data-centre address. A hostname, or an address outside Telegram's ranges,
// does not match: the address is the only attribution this line carries.
func singBoxTelegramHTTPProbe(src events.Source, msg string) (inbound, dc string, ok bool) {
	if src != events.SrcSingBox || !strings.Contains(msg, telegramHTTPProbeTail) {
		return "", "", false
	}
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))
	m := telegramHTTPProbeRe.FindStringSubmatch(clean)
	if len(m) != 3 {
		return "", "", false
	}
	addr, ok := telegramAddr(m[2])
	if !ok {
		return "", "", false
	}
	return m[1], addr.String(), true
}

// telegramAddr parses a URL host (IP literal, optionally bracketed and/or with
// a port) and reports whether it lies inside Telegram's published ranges.
func telegramAddr(host string) (netip.Addr, bool) {
	var addr netip.Addr
	if ap, err := netip.ParseAddrPort(host); err == nil {
		addr = ap.Addr()
	} else if a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")); err == nil {
		addr = a
	} else {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	for _, p := range telegramNetworks {
		if p.Contains(addr) {
			return addr, true
		}
	}
	return netip.Addr{}, false
}

type dnsLogFilter struct {
	policy      string
	suppressed  int
	cached      int
	exchanged   int
	lastFlushAt time.Time
}

func newDNSLogFilter(policy string) *dnsLogFilter {
	switch strings.ToLower(strings.TrimSpace(policy)) {
	case "aggregate", "drop", "pass":
		return &dnsLogFilter{policy: strings.ToLower(strings.TrimSpace(policy))}
	default:
		return &dnsLogFilter{policy: "drop"}
	}
}

func (f *dnsLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	kind, ok := singBoxDNSTraceKind(msg)
	if ctx.source != events.SrcSingBox || !ok {
		return logFilterContinue
	}
	switch f.policy {
	case "pass":
		return logFilterContinue
	case "drop":
		return logFilterDrop
	default:
		f.suppressed++
		switch kind {
		case "cached":
			f.cached++
		case "exchanged":
			f.exchanged++
		}
		if f.lastFlushAt.IsZero() {
			f.lastFlushAt = now
		}
		if now.Sub(f.lastFlushAt) >= packetLogAggregateInterval {
			f.flushAt(ctx, now)
		}
		return logFilterDrop
	}
}

func (f *dnsLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	f.flushAt(ctx, now)
}

func (f *dnsLogFilter) flushAt(ctx *logFilterContext, at time.Time) {
	if f.suppressed == 0 {
		return
	}
	logger.Forward(ctx.log, ctx.bus, events.LvlInfo, ctx.source, ctx.client,
		fmt.Sprintf("suppressed %d sing-box DNS trace log lines (cached=%d exchanged=%d)",
			f.suppressed, f.cached, f.exchanged))
	f.suppressed = 0
	f.cached = 0
	f.exchanged = 0
	f.lastFlushAt = at
}

// deadLoopbackDNSLogFilter rewords the B74 boot-noise line: the Windows DNS
// client (svchost/dnscache) does a TCP fallback to 127.0.0.1:53, where only
// ICS's UDP listener exists, so the dial gets an RST and sing-box logs
//
//	connection: open outbound connection: dial tcp 127.0.0.1:53: connectex:
//	No connection could be made because the target machine actively refused it.
//
// at ERROR. The dial is direct because the DNS storm guard (route.rules[0],
// svchost+port53 -> direct) matches BEFORE the config.yaml 127.0.0.0/8:53
// block rule, so that rule never silences this path. It is harmless one-shot
// boot noise (the resolver falls back); we reword the first occurrence to a
// plain-language INFO and aggregate repeats. Investigated 2026-07-02 — see
// BACKLOG B74 for the full trace.
type deadLoopbackDNSLogFilter struct {
	suppressed  int
	lastFlushAt time.Time
}

func newDeadLoopbackDNSLogFilter() *deadLoopbackDNSLogFilter {
	return &deadLoopbackDNSLogFilter{}
}

func (f *deadLoopbackDNSLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	if !isSingBoxDeadLoopbackDNSDial(ctx.source, msg) {
		return logFilterContinue
	}
	// First occurrence: emit our reworded INFO and drop the raw ERROR line.
	if f.lastFlushAt.IsZero() {
		f.lastFlushAt = now
		logger.Forward(ctx.log, ctx.bus, events.LvlInfo, ctx.source, ctx.client,
			"Windows DNS client probed 127.0.0.1:53 over TCP - nothing listens there (ICS answers UDP only); harmless, the resolver falls back (B74)")
		return logFilterDrop
	}
	f.suppressed++
	if now.Sub(f.lastFlushAt) >= packetLogAggregateInterval {
		f.flushAt(ctx, now)
	}
	return logFilterDrop
}

func (f *deadLoopbackDNSLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	f.flushAt(ctx, now)
}

func (f *deadLoopbackDNSLogFilter) flushAt(ctx *logFilterContext, at time.Time) {
	if f.suppressed == 0 {
		return
	}
	logger.Forward(ctx.log, ctx.bus, events.LvlInfo, ctx.source, ctx.client,
		fmt.Sprintf("suppressed %d repeated dead-loopback-DNS dials (127.0.0.1:53 TCP refused, B74)", f.suppressed))
	f.suppressed = 0
	f.lastFlushAt = at
}

// isSingBoxDeadLoopbackDNSDial matches the direct dial to the dead loopback
// DNS target. The `dns: exchange failed` variant is deliberately excluded —
// that shape stays owned by dnsFailureLogFilter (it would indicate a
// misconfigured 127.0.0.1 DNS server, a different condition than B74).
func isSingBoxDeadLoopbackDNSDial(src events.Source, msg string) bool {
	if src != events.SrcSingBox {
		return false
	}
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	if strings.Contains(clean, " dns: exchange failed ") {
		return false
	}
	return strings.Contains(clean, "dial tcp 127.0.0.1:53:") && strings.Contains(clean, "refused")
}

// dnsFailureLogFilter only rolls up the log lines. It used to raise
// "runtime.singbox.dns" ("edit dns.servers => direct") on any single failure
// and never clear it; whether failures amount to something worth a chip is now
// the supervisor's outbound-failure alarm's call (OnEgressFailure), fed by the
// egress-failure tally from these same lines.
type dnsFailureLogFilter struct {
	suppressed  int
	last        string
	lastFlushAt time.Time
}

func newDNSFailureLogFilter() *dnsFailureLogFilter {
	return &dnsFailureLogFilter{}
}

func (f *dnsFailureLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	if ctx.source != events.SrcSingBox || !isSingBoxDNSExchangeFailure(ctx.source, msg) {
		return logFilterContinue
	}
	if f.lastFlushAt.IsZero() {
		f.lastFlushAt = now
		f.last = summarizeDNSFailure(msg)
		// Environmental: the outbound DNS path / underlay detour hiccuped (EOF,
		// deadline, i/o timeout), not a sing-box fault — surface at WARN, not
		// ERROR. Emit directly so the level is ours; the pipeline forward()
		// would re-derive ERROR from the raw line's "ERROR" prefix via
		// pipedLogLevel. The flushAt summary below is WARN to match.
		logger.Forward(ctx.log, ctx.bus, events.LvlWarn, ctx.source, ctx.client, msg)
		return logFilterDrop
	}
	f.suppressed++
	f.last = summarizeDNSFailure(msg)
	if now.Sub(f.lastFlushAt) >= packetLogAggregateInterval {
		f.flushAt(ctx, now)
	}
	return logFilterDrop
}

func (f *dnsFailureLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	f.flushAt(ctx, now)
}

func (f *dnsFailureLogFilter) flushAt(ctx *logFilterContext, at time.Time) {
	if f.suppressed == 0 {
		return
	}
	msg := fmt.Sprintf("suppressed %d repeated sing-box DNS exchange failure log lines", f.suppressed)
	if f.last != "" {
		msg += " (last: " + f.last + ")"
	}
	// WARN, not ERROR: this class is environmental (upstream DNS / underlay
	// detour churn), self-healing on retry — see the first-occurrence note in Handle.
	logger.Forward(ctx.log, ctx.bus, events.LvlWarn, ctx.source, ctx.client, msg)
	f.suppressed = 0
	f.last = ""
	f.lastFlushAt = at
}

type malformedDNSPacketLogFilter struct {
	suppressed  int
	last        string
	lastFlushAt time.Time
	lastAlertAt time.Time
}

func newMalformedDNSPacketLogFilter() *malformedDNSPacketLogFilter {
	return &malformedDNSPacketLogFilter{}
}

func (f *malformedDNSPacketLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	if ctx.source != events.SrcSingBox || !isSingBoxMalformedDNSPacket(ctx.source, msg) {
		return logFilterContinue
	}
	if f.lastAlertAt.IsZero() || now.Sub(f.lastAlertAt) >= runtimeAlertInterval {
		f.lastAlertAt = now
		emitLogFilterRuntimeAlert(ctx, now, singBoxMalformedDNSRuntimeAlert())
	}
	if f.lastFlushAt.IsZero() {
		f.lastFlushAt = now
		f.last = summarizeMalformedDNSPacket(msg)
		return logFilterForward
	}
	f.suppressed++
	f.last = summarizeMalformedDNSPacket(msg)
	if now.Sub(f.lastFlushAt) >= packetLogAggregateInterval {
		f.flushAt(ctx, now)
	}
	return logFilterDrop
}

func (f *malformedDNSPacketLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	f.flushAt(ctx, now)
}

func (f *malformedDNSPacketLogFilter) flushAt(ctx *logFilterContext, at time.Time) {
	if f.suppressed == 0 {
		return
	}
	msg := fmt.Sprintf("suppressed %d repeated sing-box malformed DNS packet log lines", f.suppressed)
	if f.last != "" {
		msg += " (last: " + f.last + ")"
	}
	logger.Forward(ctx.log, ctx.bus, events.LvlError, ctx.source, ctx.client, msg)
	f.suppressed = 0
	f.last = ""
	f.lastFlushAt = at
}

// outboundDialFailureLogFilter rewrites sing-box outbound dial-failure lines
// — "connection: open outbound connection: dial tcp <dest>: <reason>" — into
// plain-language WARN lines that separate the *reporter* (sing-box) from the
// *cause* (remote host down, underlay tunnel gone, port closed). The raw lines
// read like a sing-box fault even though routing worked and sing-box merely
// surfaced a failed dial, so users reading the log blamed sing-box. We forward
// one reworded line per reason-class and roll up the repeats every
// packetLogAggregateInterval (same shape as B87 / dnsFailureLogFilter).
//
// Level is WARN for every class: these are environment conditions (destination
// or underlay unavailable), not pilot errors. The 127.0.0.1 refused case is
// intentionally NOT handled here — the earlier localProxyFailureLogFilter owns
// it (it maps the loopback port to a named underlay client and emits a targeted
// RuntimeAlert), and the pipeline returns before reaching this filter.
type outboundDialFailureLogFilter struct {
	buckets map[string]*outboundDialFailureBucket
}

type outboundDialFailureBucket struct {
	suppressed  int
	last        string
	lastFlushAt time.Time
}

func newOutboundDialFailureLogFilter() *outboundDialFailureLogFilter {
	return &outboundDialFailureLogFilter{buckets: map[string]*outboundDialFailureBucket{}}
}

func (f *outboundDialFailureLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	dest, class, reason, ok := singBoxOutboundDialFailure(ctx.source, msg)
	if !ok {
		return logFilterContinue
	}
	b := f.buckets[class]
	if b == nil {
		b = &outboundDialFailureBucket{}
		f.buckets[class] = b
	}
	// First occurrence of this reason-class: forward our reworded WARN now and
	// drop the original raw line. This is Drop (not Forward) because we emit our
	// own wording — Forward would re-surface the jargon line we are replacing.
	if b.lastFlushAt.IsZero() {
		b.lastFlushAt = now
		b.last = dest
		logger.Forward(ctx.log, ctx.bus, events.LvlWarn, ctx.source, ctx.client,
			outboundDialFailureMessage(class, dest, reason))
		return logFilterDrop
	}
	b.suppressed++
	b.last = dest
	if now.Sub(b.lastFlushAt) >= packetLogAggregateInterval {
		f.flushClass(ctx, class, b, now)
	}
	return logFilterDrop
}

func (f *outboundDialFailureLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	for class, b := range f.buckets {
		f.flushClass(ctx, class, b, now)
	}
}

func (f *outboundDialFailureLogFilter) flushClass(ctx *logFilterContext, class string, b *outboundDialFailureBucket, at time.Time) {
	if b.suppressed == 0 {
		return
	}
	msg := fmt.Sprintf("suppressed %d more %s outbound failures", b.suppressed, outboundDialFailureClassNoun(class))
	if b.last != "" {
		msg += " (last: " + b.last + ")"
	}
	logger.Forward(ctx.log, ctx.bus, events.LvlWarn, ctx.source, ctx.client, msg)
	b.suppressed = 0
	b.last = ""
	b.lastFlushAt = at
}

// outboundDialFailureRe captures the destination (host:port, possibly an IPv6
// address in brackets) and the failure reason. Greedy \S+ backtracks across the
// colons inside the address until the final ": " separator before the reason.
var outboundDialFailureRe = regexp.MustCompile(`open outbound connection: dial (?:tcp|udp) (\S+): (.+)$`)

// singBoxOutboundDialFailure classifies an outbound dial failure. It returns
// the destination, a stable class key (the rollup bucket), the raw reason text
// (used for the "other" class wording), and whether the line matched.
func singBoxOutboundDialFailure(src events.Source, msg string) (dest, class, reason string, ok bool) {
	if src != events.SrcSingBox {
		return "", "", "", false
	}
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))
	m := outboundDialFailureRe.FindStringSubmatch(clean)
	if len(m) != 3 {
		return "", "", "", false
	}
	dest = strings.TrimSpace(m[1])
	reason = strings.TrimSpace(m[2])
	low := strings.ToLower(reason)
	switch {
	case strings.Contains(low, "no such network interface"):
		return dest, "no_iface", reason, true
	case strings.Contains(low, "i/o timeout"):
		return dest, "timeout", reason, true
	case strings.Contains(low, "refused"):
		// 127.0.0.1 refused belongs to localProxyFailureLogFilter (named-client
		// alert). Leave it for that filter.
		if strings.HasPrefix(dest, "127.0.0.1:") {
			return "", "", "", false
		}
		return dest, "refused", reason, true
	default:
		return dest, "other", reason, true
	}
}

func outboundDialFailureMessage(class, dest, reason string) string {
	switch class {
	case "timeout":
		return fmt.Sprintf("outbound to %s timed out - destination not responding (routing OK; sing-box only reports it)", dest)
	case "no_iface":
		return fmt.Sprintf("outbound to %s has no egress - underlay tunnel is down (start the client; sing-box only reports it)", dest)
	case "refused":
		return fmt.Sprintf("outbound to %s refused - host reachable but port closed (sing-box only reports it)", dest)
	default:
		return fmt.Sprintf("outbound to %s failed: %s (sing-box only reports it)", dest, reason)
	}
}

func outboundDialFailureClassNoun(class string) string {
	switch class {
	case "timeout":
		return "timed-out"
	case "no_iface":
		return "no-egress (underlay down)"
	case "refused":
		return "refused"
	default:
		return "failed"
	}
}

// egressFailureTallyLogFilter is an OBSERVE-ONLY filter (always returns
// logFilterContinue, never Drop/Forward) that tallies recent OUTBOUND failures
// per destination host for the "Recent egress failures" panel and the Dashboard
// egress-health line. It deliberately runs EARLY in the pipeline — before
// localProxyFailureLogFilter consumes the loopback-refused / DNS-exchange-failed
// lines — because the destination HOST a user recognises (github.com,
// archive.ubuntu.com) lives in the `dns: exchange failed for <host>` lines, and
// those are otherwise eaten by the named-client filter before any host survives.
//
// Two line shapes carry a recognisable destination:
//   - "dns: exchange failed for github.com. IN A: dial tcp 127.0.0.1:3067: ...refused"
//     -> host=github.com, cause=underlay-down, via=<proxy client on :3067>
//   - "connection: open outbound connection: dial tcp 203.0.113.19:443: i/o timeout"
//     -> host=203.0.113.19:443, cause=timeout (non-loopback only; the loopback
//     127.0.0.1:<port> dial carries no recognisable destination and is skipped —
//     its host comes from the DNS line above).
//
// Strictly alert-only-adjacent: this filter NEVER mutates state, restarts
// clients, or alters the downstream forward/suppress behaviour. It only
// publishes EgressFailureChecked snapshots.
type egressFailureTallyLogFilter struct {
	proxyClientsByPort map[int]string
	owner              func(host string, dnsName bool) EgressOwner
	tally              map[string]*egressFailureEntry
	pacer              snapshotPacer
}

type egressFailureEntry struct {
	host   string
	cause  string
	via    string
	scoped bool
	count  int
	first  time.Time
	last   time.Time
}

func newEgressFailureTallyLogFilter(proxyClientsByPort map[int]string) *egressFailureTallyLogFilter {
	return &egressFailureTallyLogFilter{
		proxyClientsByPort: proxyClientsByPort,
		tally:              map[string]*egressFailureEntry{},
	}
}

func (f *egressFailureTallyLogFilter) withOwner(owner func(host string, dnsName bool) EgressOwner) *egressFailureTallyLogFilter {
	f.owner = owner
	return f
}

func (f *egressFailureTallyLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	if host, cause, via, ok := f.parse(ctx.source, msg); ok {
		cause, via, scoped := f.attribute(host, cause, via)
		f.record(host, cause, via, scoped, now)
		f.pacer.changed(ctx, now, func() events.Event { return f.event(now) })
		if ctx.onEgressFailure != nil {
			ctx.onEgressFailure(EgressFailure{Host: host, Cause: cause, Via: via, DNSName: egressHostIsName(host), At: now})
		}
	}
	// Observe-only: never disturb the downstream forward/suppress pipeline.
	return logFilterContinue
}

func (f *egressFailureTallyLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	if f.prune(now) {
		f.pacer.pending = true
	}
}

func (f *egressFailureTallyLogFilter) sendPending(ctx *logFilterContext, now time.Time, final bool) {
	f.pacer.send(ctx, now, final, func() events.Event { return f.event(now) })
}

// parse extracts (host, cause, via) from the two recognisable egress-failure
// line shapes. Returns ok=false for everything else and for host-less loopback
// dials (their host comes from the DNS line).
func (f *egressFailureTallyLogFilter) parse(src events.Source, msg string) (host, cause, via string, ok bool) {
	if src != events.SrcSingBox {
		return "", "", "", false
	}
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))

	// Shape 1: DNS exchange failure — carries the resolved hostname even when the
	// underlying break is a loopback-proxy refusal.
	if h, reason, matched := dnsExchangeFailedHost(clean); matched {
		if egressReasonIsCancellation(reason) {
			return "", "", "", false
		}
		cause, via = f.classifyEgressReason(reason)
		return h, cause, via, true
	}

	// Shape 2: non-loopback outbound dial failure. singBoxOutboundDialFailure
	// already excludes the 127.0.0.1 refused case; we additionally skip ANY
	// loopback destination (e.g. a 127.0.0.1:<port> timeout) — that host is not
	// a destination the user recognises.
	if dest, class, _, matched := singBoxOutboundDialFailure(src, msg); matched {
		if isLoopbackHostPort(dest) {
			return "", "", "", false
		}
		return dest, egressClassFromDialClass(class), "", true
	}
	return "", "", "", false
}

// classifyEgressReason maps a raw sing-box failure reason to a stable cause
// class and, for a loopback-proxy refusal, the responsible underlay client.
func (f *egressFailureTallyLogFilter) classifyEgressReason(reason string) (cause, via string) {
	low := strings.ToLower(reason)
	if m := localProxyRefusedRe.FindStringSubmatch(low); len(m) == 2 {
		port, _ := strconv.Atoi(m[1])
		if client := strings.TrimSpace(f.proxyClientsByPort[port]); client != "" {
			return "underlay-down", client
		}
		if port > 0 {
			return "underlay-down", ":" + strconv.Itoa(port)
		}
		return "underlay-down", ""
	}
	switch {
	case strings.Contains(low, "i/o timeout"):
		return "timeout", ""
	case strings.Contains(low, "no such network interface"):
		return "no-egress", ""
	case strings.Contains(low, "refused"):
		return "refused", ""
	default:
		return "other", ""
	}
}

// attribute names the underlay client behind host — the client its explicit
// route goes through, or for a DNS-line host the client its DNS rule's server
// goes through — and returns the cause, via and scoped flag to record. While
// that client is not ready the failure is its state, whatever reason sing-box
// printed: EPERM from the fail-closed block, "unreachable host" from an adapter
// that is not up yet. 2026-10-03 every start read "Egress: FAIL — outbound
// failing" for 90 s because corp names failed exactly so while the corp
// tunnels were still connecting.
func (f *egressFailureTallyLogFilter) attribute(host, cause, via string) (string, string, bool) {
	if f.owner == nil {
		return cause, via, false
	}
	name, dnsName := host, egressHostIsName(host)
	if !dnsName {
		name, _, _ = net.SplitHostPort(host)
	}
	o := f.owner(name, dnsName)
	if o.Client == "" || (via != "" && via != o.Client) {
		// No explicit rule, or the line itself names another path (a loopback
		// proxy port): the line is the evidence, the config only a prediction.
		return cause, via, false
	}
	if !o.Ready {
		return "underlay-down", o.Client, o.Scoped
	}
	return cause, o.Client, o.Scoped
}

// egressHostIsName reports whether a tally host came from a DNS line (a bare
// name, resolved by DNS rules) rather than a dial line (host:port, routed by
// route rules).
func egressHostIsName(host string) bool {
	_, _, err := net.SplitHostPort(host)
	return err != nil
}

func (f *egressFailureTallyLogFilter) record(host, cause, via string, scoped bool, now time.Time) {
	if f.tally == nil {
		f.tally = map[string]*egressFailureEntry{}
	}
	e := f.tally[host]
	if e == nil {
		if len(f.tally) >= maxEgressFailureHosts {
			f.dropOldest()
		}
		e = &egressFailureEntry{host: host, first: now}
		f.tally[host] = e
	}
	e.count++
	e.cause = cause
	e.via = via
	e.scoped = scoped
	e.last = now
}

// dropOldest forgets the host that has not failed for the longest time.
func (f *egressFailureTallyLogFilter) dropOldest() {
	var oldest *egressFailureEntry
	for _, e := range f.tally {
		if oldest == nil || e.last.Before(oldest.last) {
			oldest = e
		}
	}
	if oldest != nil {
		delete(f.tally, oldest.host)
	}
}

func (f *egressFailureTallyLogFilter) prune(now time.Time) bool {
	cut := now.Add(-egressFailureWindow)
	removed := false
	for host, e := range f.tally {
		if e.last.Before(cut) {
			delete(f.tally, host)
			removed = true
		}
	}
	return removed
}

func (f *egressFailureTallyLogFilter) snapshot(now time.Time) []events.EgressFailureStat {
	f.prune(now)
	out := make([]events.EgressFailureStat, 0, len(f.tally))
	for _, e := range f.tally {
		out = append(out, events.EgressFailureStat{
			Host:   e.host,
			Cause:  e.cause,
			Via:    e.via,
			Scoped: e.scoped,
			Count:  e.count,
			First:  e.first,
			Last:   e.last,
		})
	}
	return out
}

func (f *egressFailureTallyLogFilter) event(now time.Time) events.Event {
	return events.Event{Kind: events.EgressFailureChecked, At: now, EgressFailures: f.snapshot(now)}
}

// dnsExchangeFailedRe captures the resolved hostname and the failure reason from
// a sing-box "dns: exchange failed for <host>. IN <TYPE>: <reason>" line. The
// host group is non-greedy up to the " IN <TYPE>:" separator.
var dnsExchangeFailedRe = regexp.MustCompile(`dns: exchange failed for (\S+) IN \w+: (.+)$`)

func dnsExchangeFailedHost(clean string) (host, reason string, ok bool) {
	m := dnsExchangeFailedRe.FindStringSubmatch(clean)
	if len(m) != 3 {
		return "", "", false
	}
	host = strings.TrimSuffix(strings.TrimSpace(m[1]), ".")
	reason = strings.TrimSpace(m[2])
	if host == "" {
		return "", "", false
	}
	return host, reason, true
}

func egressReasonIsCancellation(reason string) bool {
	low := strings.ToLower(reason)
	return strings.Contains(low, "context canceled") ||
		strings.Contains(low, "operation was canceled")
}

// egressClassFromDialClass maps singBoxOutboundDialFailure's class vocabulary
// onto the EgressFailureStat cause vocabulary.
func egressClassFromDialClass(class string) string {
	switch class {
	case "timeout":
		return "timeout"
	case "no_iface":
		return "no-egress"
	case "refused":
		return "refused"
	default:
		return "other"
	}
}

// isLoopbackHostPort reports whether a "host:port" (or bare host) destination is
// a loopback address — used to keep 127.0.0.1 proxy dials out of the per-host
// egress-failure tally (their recognisable host comes from the DNS line).
func isLoopbackHostPort(dest string) bool {
	dest = strings.TrimSpace(dest)
	if dest == "" {
		return false
	}
	host := dest
	if h, _, err := net.SplitHostPort(dest); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	switch strings.ToLower(host) {
	case "127.0.0.1", "::1", "localhost":
		return true
	}
	return strings.HasPrefix(host, "127.")
}

// malformedInboundLogFilter rewrites sing-box "process connection ... read http
// request: malformed HTTP request \"<bytes>\"" lines. Such a line means a client
// spoke the WRONG protocol to an inbound (canonical case: a SOCKS5 client
// pointed at the http-bridge :18080). The raw line dumps the bytes as an opaque
// Go-escaped string (\x05\x01\x00...); we decode them and name the protocol via
// wirefp, so the log reads "inbound http[http-bridge] got SOCKS5 client greeting
// from <peer>" instead of the byte soup. Aggregated per (tag,label) like the
// other reword filters; WARN -- a client misconfiguration, not a sing-box fault.
// peerProcessResolver best-effort maps a loopback connector's ephemeral source
// port (and optional destination port) to its owning process name + PID. nil =
// no attribution (tests, non-Windows). Backed in production by
// discover.LoopbackConnectorProcess.
type peerProcessResolver func(sourcePort, destPort int) (string, int)

type malformedInboundLogFilter struct {
	buckets map[string]*malformedInboundBucket
	// tally aggregates per (tag,peer) for the "Proxy handshake errors" panel:
	// who knocked, how many times, and the window. Separate from buckets (which
	// drives log-line suppression by (tag,label)) because the panel wants
	// per-peer counts, not per-protocol log rollups.
	tally map[string]*handshakeTally
	// resolve attributes the loopback connector to a process; nil = no lookup.
	resolve peerProcessResolver
	pacer   snapshotPacer
}

type malformedInboundBucket struct {
	proto       string
	tag         string
	label       string
	suppressed  int
	lastPeer    string
	lastFlushAt time.Time
}

type handshakeTally struct {
	tag     string
	proto   string
	peer    string
	process string
	pid     int
	label   string
	count   int
	first   time.Time
	last    time.Time
}

func newMalformedInboundLogFilter(resolve peerProcessResolver) *malformedInboundLogFilter {
	return &malformedInboundLogFilter{
		buckets: map[string]*malformedInboundBucket{},
		tally:   map[string]*handshakeTally{},
		resolve: resolve,
	}
}

func (f *malformedInboundLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	proto, tag, peer, label, ok := parseMalformedInbound(ctx.source, msg)
	if !ok {
		return logFilterContinue
	}
	// Tally every occurrence (this runs BEFORE the per-(tag,label) suppression
	// below, so the count is accurate) and publish a fresh snapshot for the
	// "Proxy handshake errors" panel.
	f.recordHandshake(proto, tag, peer, label, now)
	f.pacer.changed(ctx, now, func() events.Event { return f.event(now) })

	key := tag + "\x00" + label
	b := f.buckets[key]
	if b == nil {
		b = &malformedInboundBucket{proto: proto, tag: tag, label: label}
		f.buckets[key] = b
	}
	// First occurrence of this (tag,label): forward the reworded WARN now and
	// drop the raw byte-dump line. Drop (not Forward) because we emit our own
	// wording in place of the jargon line.
	if b.lastFlushAt.IsZero() {
		b.lastFlushAt = now
		b.lastPeer = peer
		logger.Forward(ctx.log, ctx.bus, events.LvlWarn, ctx.source, ctx.client,
			malformedInboundMessage(proto, tag, peer, label))
		return logFilterDrop
	}
	b.suppressed++
	b.lastPeer = peer
	if now.Sub(b.lastFlushAt) >= packetLogAggregateInterval {
		f.flush(ctx, b, now)
	}
	return logFilterDrop
}

func (f *malformedInboundLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	for _, b := range f.buckets {
		f.flush(ctx, b, now)
	}
	// The last snapshot of this process must not list sources outside the window.
	if f.pruneTally(now) {
		f.pacer.pending = true
	}
}

func (f *malformedInboundLogFilter) sendPending(ctx *logFilterContext, now time.Time, final bool) {
	f.pacer.send(ctx, now, final, func() events.Event { return f.event(now) })
}

func (f *malformedInboundLogFilter) recordHandshake(proto, tag, peer, label string, now time.Time) {
	// Aggregate by remote HOST, not host:port -- a retrying client uses a fresh
	// ephemeral source port each attempt, so keying on the full peer would
	// fragment the count into one-per-attempt. The "who" is the IP.
	host, srcPort := peer, 0
	if h, p, err := net.SplitHostPort(peer); err == nil && h != "" {
		host = h
		if n, convErr := strconv.Atoi(p); convErr == nil {
			srcPort = n
		}
	}
	if f.tally == nil {
		f.tally = map[string]*handshakeTally{}
	}
	key := tag + "\x00" + host
	t := f.tally[key]
	if t == nil {
		t = &handshakeTally{tag: tag, proto: proto, peer: host, first: now}
		f.tally[key] = t
	}
	t.count++
	t.label = label
	t.last = now
	// Best-effort attribution: while still unresolved, map this hit's ephemeral
	// source port to the owning local process. The offending socket is
	// short-lived, but a retrying client reconnects, so a later hit can land the
	// name even when this one races the closed socket. host-only peers cannot be
	// resolved.
	if t.process == "" && f.resolve != nil && srcPort > 0 {
		if name, pid := f.resolve(srcPort, 0); name != "" || pid > 0 {
			t.process, t.pid = name, pid
		}
	}
}

// pruneTally drops sources whose last hit is older than proxyHandshakeWindow.
// Returns whether anything was removed (so the caller can re-publish).
func (f *malformedInboundLogFilter) pruneTally(now time.Time) bool {
	cut := now.Add(-proxyHandshakeWindow)
	removed := false
	for key, t := range f.tally {
		if t.last.Before(cut) {
			delete(f.tally, key)
			removed = true
		}
	}
	return removed
}

// handshakeSnapshot projects the live tally into the plain-data event shape.
// Order is left to the UI (it sorts by count); pruning happens here too so a
// snapshot never includes aged-out sources.
func (f *malformedInboundLogFilter) handshakeSnapshot(now time.Time) []events.ProxyHandshakeStat {
	f.pruneTally(now)
	out := make([]events.ProxyHandshakeStat, 0, len(f.tally))
	for _, t := range f.tally {
		out = append(out, events.ProxyHandshakeStat{
			Tag:     t.tag,
			Proto:   t.proto,
			Peer:    t.peer,
			Process: t.process,
			PID:     t.pid,
			Label:   t.label,
			Count:   t.count,
			First:   t.first,
			Last:    t.last,
		})
	}
	return out
}

func (f *malformedInboundLogFilter) event(now time.Time) events.Event {
	return events.Event{Kind: events.ProxyHandshakeChecked, At: now, HandshakeMismatches: f.handshakeSnapshot(now)}
}

func (f *malformedInboundLogFilter) flush(ctx *logFilterContext, b *malformedInboundBucket, at time.Time) {
	if b.suppressed == 0 {
		return
	}
	msg := fmt.Sprintf("suppressed %d more '%s' attempts on inbound %s[%s]", b.suppressed, b.label, b.proto, b.tag)
	if b.lastPeer != "" {
		msg += " (last from " + b.lastPeer + ")"
	}
	logger.Forward(ctx.log, ctx.bus, events.LvlWarn, ctx.source, ctx.client, msg)
	b.suppressed = 0
	b.lastPeer = ""
	b.lastFlushAt = at
}

// malformedInboundRe captures inbound proto, tag, peer, and the Go-quoted byte
// payload from sing-box's malformed-request line. The payload group is greedy up
// to the final closing quote so any internal escaped quotes survive for Unquote.
var malformedInboundRe = regexp.MustCompile(`inbound/(\w+)\[([^\]]+)\]: process connection from (\S+): .*?malformed (?:\w+ )?request "(.*)"\s*$`)

// parseMalformedInbound matches the malformed-request line, decodes the Go-quoted
// byte payload, and fingerprints it via wirefp. label is the human protocol name.
func parseMalformedInbound(src events.Source, msg string) (proto, tag, peer, label string, ok bool) {
	if src != events.SrcSingBox {
		return "", "", "", "", false
	}
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))
	m := malformedInboundRe.FindStringSubmatch(clean)
	if len(m) != 5 {
		return "", "", "", "", false
	}
	proto, tag, peer = m[1], m[2], m[3]
	if unq, err := strconv.Unquote(`"` + m[4] + `"`); err == nil {
		label = wirefp.Describe([]byte(unq))
	} else {
		label = "unparsed bytes"
	}
	return proto, tag, peer, label, true
}

func malformedInboundMessage(proto, tag, peer, label string) string {
	base := fmt.Sprintf("inbound %s[%s] got %s from %s -- protocol mismatch", proto, tag, label, peer)
	if strings.HasPrefix(label, "SOCKS") && proto == "http" {
		return base + " (a SOCKS client is pointed at an HTTP proxy port; point it at a socks/mixed inbound or remove its proxy)"
	}
	return base + fmt.Sprintf(" (client spoke a different protocol than this %s inbound expects)", proto)
}

type localProxyFailureLogFilter struct {
	proxyClientsByPort    map[int]string
	requireKnownClient    bool
	lastAlertByKey        map[string]time.Time
	suppressed            int
	last                  string
	lastFlushAt           time.Time
	transitionSuppressed  int
	transitionLast        string
	transitionClient      string
	transitionLastFlushAt time.Time
	transitionLoggedByKey map[string]bool
}

func newLocalProxyFailureLogFilter() *localProxyFailureLogFilter {
	return &localProxyFailureLogFilter{}
}

func newMappedLocalProxyFailureLogFilter(proxyClientsByPort map[int]string) *localProxyFailureLogFilter {
	return &localProxyFailureLogFilter{
		proxyClientsByPort:    proxyClientsByPort,
		requireKnownClient:    true,
		lastAlertByKey:        map[string]time.Time{},
		transitionLoggedByKey: map[string]bool{},
	}
}

func (f *localProxyFailureLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	if connID, client, ok := singBoxProxyOutbound(ctx.source, msg); ok {
		ctx.noteProxyOutbound(connID, client, now)
		return logFilterContinue
	}

	failure, ok := f.detectFailure(ctx, msg, now)
	if !ok {
		return logFilterContinue
	}

	if f.isProxyTransition(ctx, failure, now) {
		f.recordTransitionFailure(ctx, msg, now, failure)
		return logFilterDrop
	}

	if failure.Client != "" {
		f.emitRuntimeAlert(ctx, now, failure)
	}
	if f.lastFlushAt.IsZero() {
		f.lastFlushAt = now
		f.last = summarizeLocalProxyFailure(msg)
		return logFilterForward
	}
	f.suppressed++
	f.last = summarizeLocalProxyFailure(msg)
	if now.Sub(f.lastFlushAt) >= packetLogAggregateInterval {
		f.flushAt(ctx, now)
	}
	return logFilterDrop
}

func (f *localProxyFailureLogFilter) detectFailure(ctx *logFilterContext, msg string, now time.Time) (localProxyFailure, bool) {
	if port, ok := singBoxLocalProxyRefusedPort(ctx.source, msg); ok {
		client := strings.TrimSpace(f.proxyClientsByPort[port])
		if f.requireKnownClient && client == "" {
			return localProxyFailure{}, false
		}
		return localProxyFailure{Port: port, Client: client, Cause: localProxyFailureDown}, true
	}
	if !isSingBoxProxyTransportEOF(ctx.source, msg) {
		return localProxyFailure{}, false
	}
	connID := singBoxConnectionID(msg)
	if connID == "" {
		return localProxyFailure{}, false
	}
	client, ok := ctx.proxyClientForConnection(connID, now)
	if !ok {
		return localProxyFailure{}, false
	}
	if f.requireKnownClient && !proxyClientKnown(f.proxyClientsByPort, client) {
		return localProxyFailure{}, false
	}
	return localProxyFailure{
		Port:   proxyClientPort(f.proxyClientsByPort, client),
		Client: client,
		Cause:  localProxyFailureTransport,
	}, true
}

func (f *localProxyFailureLogFilter) isProxyTransition(ctx *logFilterContext, failure localProxyFailure, now time.Time) bool {
	if failure.Client == "" || ctx.proxyTransitionActive == nil {
		return false
	}
	return ctx.proxyTransitionActive(failure.Client, now)
}

func (f *localProxyFailureLogFilter) recordTransitionFailure(ctx *logFilterContext, msg string, now time.Time, failure localProxyFailure) {
	client := strings.TrimSpace(failure.Client)
	if client == "" {
		client = "proxy"
	}
	key := strings.ToLower(client)
	if f.transitionLoggedByKey == nil {
		f.transitionLoggedByKey = map[string]bool{}
	}
	if !f.transitionLoggedByKey[key] {
		f.transitionLoggedByKey[key] = true
		logger.Forward(ctx.log, ctx.bus, events.LvlWarn, ctx.source, client,
			fmt.Sprintf("%s proxy is reconfiguring after TUN/ownership change; suppressing transient local proxy failures", displayClientName(client)))
	}
	f.transitionSuppressed++
	f.transitionLast = summarizeLocalProxyFailure(msg)
	f.transitionClient = client
	if f.transitionLastFlushAt.IsZero() {
		f.transitionLastFlushAt = now
	}
	if now.Sub(f.transitionLastFlushAt) >= packetLogAggregateInterval {
		f.flushTransitionAt(ctx, now)
	}
}

func (f *localProxyFailureLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	f.flushAt(ctx, now)
	f.flushTransitionAt(ctx, now)
}

func (f *localProxyFailureLogFilter) flushAt(ctx *logFilterContext, at time.Time) {
	if f.suppressed == 0 {
		return
	}
	msg := fmt.Sprintf("suppressed %d repeated sing-box local proxy failure log lines", f.suppressed)
	if f.last != "" {
		msg += " (last: " + f.last + ")"
	}
	logger.Forward(ctx.log, ctx.bus, events.LvlError, ctx.source, ctx.client, msg)
	f.suppressed = 0
	f.last = ""
	f.lastFlushAt = at
}

func (f *localProxyFailureLogFilter) flushTransitionAt(ctx *logFilterContext, at time.Time) {
	if f.transitionSuppressed == 0 {
		return
	}
	client := strings.TrimSpace(f.transitionClient)
	if client == "" {
		client = "proxy"
	}
	msg := fmt.Sprintf("suppressed %d %s proxy transition failures", f.transitionSuppressed, displayClientName(client))
	if f.transitionLast != "" {
		msg += " (last: " + f.transitionLast + ")"
	}
	logger.Forward(ctx.log, ctx.bus, events.LvlWarn, ctx.source, client, msg)
	f.transitionSuppressed = 0
	f.transitionLast = ""
	f.transitionClient = ""
	f.transitionLastFlushAt = at
}

func (f *localProxyFailureLogFilter) emitRuntimeAlert(ctx *logFilterContext, now time.Time, failure localProxyFailure) {
	key := failure.Cause + "\x00" + failure.Client + "\x00" + strconv.Itoa(failure.Port)
	if f.lastAlertByKey == nil {
		f.lastAlertByKey = map[string]time.Time{}
	}
	if last, exists := f.lastAlertByKey[key]; exists && now.Sub(last) < runtimeAlertInterval {
		return
	}
	f.lastAlertByKey[key] = now
	emitLogFilterRuntimeAlert(ctx, now, localProxyFailureRuntimeAlert(failure))
}

func emitLogFilterRuntimeAlert(ctx *logFilterContext, at time.Time, finding events.ConfigFinding) {
	if ctx.emitRuntimeAlert == nil {
		return
	}
	ctx.emitRuntimeAlert(at, finding)
}

func isSingBoxShutdownDNSCancel(src events.Source, msg string) bool {
	if src != events.SrcSingBox {
		return false
	}
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	return strings.Contains(clean, " dns: exchange failed ") &&
		(strings.Contains(clean, ": context canceled") ||
			strings.Contains(clean, ": operation was canceled"))
}

func isSingBoxPacketLog(msg string) bool {
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	return strings.Contains(clean, " packet connection") &&
		(strings.Contains(clean, "inbound/tun") || strings.Contains(clean, "outbound/"))
}

func singBoxDNSTraceKind(msg string) (string, bool) {
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	switch {
	case strings.Contains(clean, " dns: cached "):
		return "cached", true
	case strings.Contains(clean, " dns: exchanged "):
		return "exchanged", true
	default:
		return "", false
	}
}

func isSingBoxDNSExchangeFailure(src events.Source, msg string) bool {
	if src != events.SrcSingBox {
		return false
	}
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	return strings.Contains(clean, " dns: exchange failed ")
}

func summarizeDNSFailure(msg string) string {
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))
	if idx := strings.Index(clean, "dns: exchange failed for "); idx >= 0 {
		clean = clean[idx+len("dns: exchange failed for "):]
	}
	if len(clean) > 180 {
		clean = clean[:180] + "..."
	}
	return clean
}

func isSingBoxMalformedDNSPacket(src events.Source, msg string) bool {
	if src != events.SrcSingBox {
		return false
	}
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	return strings.Contains(clean, "router: process dns packet: unpack request")
}

func singBoxMalformedDNSRuntimeAlert() events.ConfigFinding {
	return events.ConfigFinding{
		Level:      runtimeAlertLevelWarn,
		Field:      "runtime.singbox.dns_packet",
		Message:    "sing-box is receiving malformed DNS packets on the TUN DNS path",
		Suggestion: "check competing VPN/TUN/DNS ownership and DNS hijack loops; disable proxy-client TUN mode and keep sing-box as the only routing owner",
	}
}

func summarizeMalformedDNSPacket(msg string) string {
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))
	if idx := strings.Index(clean, "router: process DNS packet: unpack request: "); idx >= 0 {
		clean = clean[idx+len("router: process DNS packet: unpack request: "):]
	}
	if len(clean) > 180 {
		clean = clean[:180] + "..."
	}
	return clean
}

type localProxyFailure struct {
	Port   int
	Client string
	Cause  string
}

const (
	localProxyFailureDown      = "down"
	localProxyFailureTransport = "transport"
)

var localProxyRefusedRe = regexp.MustCompile(`dial tcp 127\.0\.0\.1:(\d+): .*refused`)
var singBoxProxyOutboundRe = regexp.MustCompile(`\[[0-9]+\]\s+\[([0-9]+)\s[^\]]*\]\s+outbound/(?:socks|http)\[([^\]]+)\]: outbound connection`)
var singBoxConnIDRe = regexp.MustCompile(`\[[0-9]+\]\s+\[([0-9]+)\s`)

func singBoxLocalProxyRefusedPort(src events.Source, msg string) (int, bool) {
	if src != events.SrcSingBox {
		return 0, false
	}
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	m := localProxyRefusedRe.FindStringSubmatch(clean)
	if len(m) != 2 {
		return 0, false
	}
	port, err := strconv.Atoi(m[1])
	if err != nil || port <= 0 || port > 65535 {
		return 0, false
	}
	return port, true
}

func singBoxProxyOutbound(src events.Source, msg string) (string, string, bool) {
	if src != events.SrcSingBox {
		return "", "", false
	}
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))
	m := singBoxProxyOutboundRe.FindStringSubmatch(clean)
	if len(m) != 3 {
		return "", "", false
	}
	connID := strings.TrimSpace(m[1])
	client := strings.TrimSpace(m[2])
	if connID == "" || client == "" {
		return "", "", false
	}
	return connID, client, true
}

func singBoxConnectionID(msg string) string {
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))
	m := singBoxConnIDRe.FindStringSubmatch(clean)
	if len(m) != 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

func isSingBoxProxyTransportEOF(src events.Source, msg string) bool {
	if src != events.SrcSingBox {
		return false
	}
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	if !strings.Contains(clean, "eof") {
		return false
	}
	return strings.Contains(clean, " dns: exchange failed ") ||
		strings.Contains(clean, " router: process dns packet: ")
}

func localProxyFailureRuntimeAlert(f localProxyFailure) events.ConfigFinding {
	name := displayClientName(f.Client)
	if f.Cause == localProxyFailureTransport {
		return events.ConfigFinding{
			Level:   runtimeAlertLevelWarn,
			Field:   "runtime.client." + f.Client + ".proxy_transport",
			Client:  f.Client,
			Message: fmt.Sprintf("%s proxy transport closed DNS traffic", name),
			Suggestion: fmt.Sprintf(
				"%s proxy transport is closing DNS requests; keep TUN off and verify %s proxy/system-proxy/rule-based port is enabled",
				name, name),
		}
	}
	return events.ConfigFinding{
		Level:   runtimeAlertLevelWarn,
		Field:   "runtime.client." + f.Client + ".proxy_down",
		Client:  f.Client,
		Message: fmt.Sprintf("%s proxy port %d is unavailable", name, f.Port),
		Suggestion: fmt.Sprintf(
			"%s proxy port %d is not reachable; enable %s proxy/system-proxy/rule-based port and keep TUN off",
			name, f.Port, name),
	}
}

type proxyActivity struct {
	client string
	at     time.Time
}

func (ctx *logFilterContext) noteProxyOutbound(connID, client string, now time.Time) {
	connID = strings.TrimSpace(connID)
	client = strings.TrimSpace(client)
	if connID == "" || client == "" {
		return
	}
	if ctx.proxyActivityByID == nil {
		ctx.proxyActivityByID = map[string]proxyActivity{}
	}
	for id, activity := range ctx.proxyActivityByID {
		if now.Sub(activity.at) > proxyTransportCorrelationWindow {
			delete(ctx.proxyActivityByID, id)
		}
	}
	ctx.proxyActivityByID[connID] = proxyActivity{client: client, at: now}
}

func (ctx *logFilterContext) proxyClientForConnection(connID string, now time.Time) (string, bool) {
	if ctx.proxyActivityByID == nil {
		return "", false
	}
	activity, ok := ctx.proxyActivityByID[strings.TrimSpace(connID)]
	if !ok || now.Sub(activity.at) > proxyTransportCorrelationWindow {
		return "", false
	}
	return activity.client, true
}

func proxyClientKnown(byPort map[int]string, client string) bool {
	client = strings.TrimSpace(client)
	if client == "" {
		return false
	}
	for _, configured := range byPort {
		if configured == client {
			return true
		}
	}
	return false
}

func proxyClientPort(byPort map[int]string, client string) int {
	client = strings.TrimSpace(client)
	if client == "" {
		return 0
	}
	for port, configured := range byPort {
		if configured == client {
			return port
		}
	}
	return 0
}

func summarizeLocalProxyFailure(msg string) string {
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))
	if idx := strings.Index(clean, "router: process DNS packet: "); idx >= 0 {
		clean = clean[idx+len("router: process DNS packet: "):]
	}
	if len(clean) > 180 {
		clean = clean[:180] + "..."
	}
	return clean
}

func displayClientName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return "Client"
	}
	return strings.ToUpper(name[:1]) + name[1:]
}

var ansiSGRRe = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// socks5UpstreamRejectLogFilter implements the B73 burst-detect for
// `socks5: request rejected, code=N` lines emitted by sing-box when the
// upstream socks5 server (an underlay proxy client like Karing) rejects
// connections. A single occurrence is uninformative noise; a sustained burst
// (≥ socks5UpstreamRejectThreshold within socks5UpstreamRejectWindow) means
// the underlay tunnel or its remote endpoint is unhealthy and the user should
// look at it.
//
// Strictly alert-only: per CLAUDE.md auto-recovery rule and the B16 lesson
// (wrong detection × active recovery >> no recovery), this filter NEVER stops,
// restarts, or otherwise mutates the underlay client. It only emits a single
// RuntimeAlert (upsert) per active burst per client and clears it when the
// burst has gone quiet for one full window.
//
// The filter returns logFilterContinue so the existing DNS / local-proxy
// pipeline keeps summarising and forwarding the underlying log lines.
type socks5UpstreamRejectLogFilter struct {
	proxyClientsByPort map[int]string

	// hits keeps the timestamps of recent rejected-socks5 occurrences per
	// client (the most natural per-source bucket — see clientForReject). The
	// per-client slice is pruned to socks5UpstreamRejectWindow on every Handle
	// and after every emission, so it never grows unbounded.
	hits map[string][]time.Time

	// activeAlert tracks which clients currently have an unresolved
	// RuntimeAlert outstanding. Used for upsert/clear: re-emitting WARN while
	// the alert is still active would just spam the attention queue, and we
	// must emit a Level=0 clear when the burst goes quiet so the UI removes
	// the chip (per docs/.claude/rules/ui-attention.md).
	activeAlert map[string]time.Time
}

func newSocks5UpstreamRejectLogFilter(proxyClientsByPort map[int]string) *socks5UpstreamRejectLogFilter {
	return &socks5UpstreamRejectLogFilter{
		proxyClientsByPort: proxyClientsByPort,
		hits:               map[string][]time.Time{},
		activeAlert:        map[string]time.Time{},
	}
}

func (f *socks5UpstreamRejectLogFilter) Handle(ctx *logFilterContext, msg string, now time.Time) logFilterAction {
	// Loopback dial failures to a known client port (refused AND connectex
	// timeouts — the wedged-listener mode the refused-only filters miss) feed
	// ONLY the fail-closed early-arm sink, never the B73 reject alert: "the
	// port is not answering" and "the tunnel behind the port rejects" stay
	// separate diagnoses. Same transition gate as rejects below — a profile
	// switch legitimately fails in-flight dials.
	if client, ok := f.clientForDialFailure(ctx, msg); ok {
		if ctx.proxyTransitionActive == nil || !ctx.proxyTransitionActive(client, now) {
			ctx.noteUnderlayFlowFailure(client, singBoxUptimeSeconds(msg), now)
		}
		f.maybeClearStaleAlerts(ctx, now)
		return logFilterContinue
	}
	if !isSingBoxSocks5UpstreamReject(ctx.source, msg) {
		// Even when this line is not a reject, opportunistically expire any
		// stale active alert: if the burst stopped, the chip must clear.
		f.maybeClearStaleAlerts(ctx, now)
		return logFilterContinue
	}
	client := f.clientForReject(ctx, msg, now)
	if client == "" {
		return logFilterContinue
	}
	// Suppress counting while the orchestrator is actively driving a
	// proxy-side reconfigure (CmdSwitchProfile / TUN-handover). During that
	// window Karing legitimately rejects in-flight socks5 requests as it
	// rotates connections — those are NOT an underlay outage, just our own
	// reconfigure noise. Sister filter localProxyFailureLogFilter applies
	// the same gate (log_filters.go isProxyTransition). Without this gate a
	// rapid burst of profile-switches against a slow underlay would spuriously
	// fire the "Karing rejected N upstream connections" alert.
	if ctx.proxyTransitionActive != nil && ctx.proxyTransitionActive(client, now) {
		return logFilterContinue
	}
	// Feed the resource watcher too: on its own this line is one refused
	// connection, but paired with that client's thread/handle curve it is the
	// difference between "the core looks bloated" and "the core is bloated AND
	// traffic through it is failing right now".
	ctx.noteUpstreamReject(client, now)
	// And the fail-closed early-arm counter: a reject burst is the
	// half-alive mode (port answers, tunnel dead) the out-of-band probe
	// cannot see at all.
	ctx.noteUnderlayFlowFailure(client, singBoxUptimeSeconds(msg), now)
	bucket := append(f.prune(f.hits[client], now), now)
	f.hits[client] = bucket
	if _, active := f.activeAlert[client]; !active && len(bucket) >= socks5UpstreamRejectThreshold {
		f.activeAlert[client] = now
		emitLogFilterRuntimeAlert(ctx, now, socks5UpstreamRejectRuntimeAlert(client, len(bucket)))
	}
	return logFilterContinue
}

func (f *socks5UpstreamRejectLogFilter) Flush(ctx *logFilterContext, now time.Time) {
	f.maybeClearStaleAlerts(ctx, now)
}

// maybeClearStaleAlerts emits a Level=0 clear for any active alert whose
// most recent hit is older than the window. The orchestrator UI treats a
// matching-Field RuntimeAlert with Level=0 as the upsert-clear (see
// .claude/rules/ui-attention.md), so the attention chip disappears once the
// underlay client stops rejecting connections.
func (f *socks5UpstreamRejectLogFilter) maybeClearStaleAlerts(ctx *logFilterContext, now time.Time) {
	for client := range f.activeAlert {
		f.hits[client] = f.prune(f.hits[client], now)
		if len(f.hits[client]) == 0 {
			delete(f.activeAlert, client)
			delete(f.hits, client)
			emitLogFilterRuntimeAlert(ctx, now, socks5UpstreamRejectClearAlert(client))
		}
	}
}

func (f *socks5UpstreamRejectLogFilter) prune(in []time.Time, now time.Time) []time.Time {
	cut := now.Add(-socks5UpstreamRejectWindow)
	// Appended in time order, so only the expired head has to be looked at: under
	// a burst this runs for every line over a window of tens of thousands.
	i := 0
	for i < len(in) && !in[i].After(cut) {
		i++
	}
	return in[i:]
}

// underlayDialFailureRe matches any failed dial to a loopback port — the
// reason tail is mandatory (a success never prints "dial tcp addr: reason"),
// its content deliberately unconstrained: refused, connectex timeout and
// i/o timeout are all the same fact for the early-arm counter (a flow tried
// the client's port and failed).
var underlayDialFailureRe = regexp.MustCompile(`dial (?:tcp|udp) 127\.0\.0\.1:(\d+): \S`)

// singBoxUptimeRe captures the [NNNNN] uptime-seconds stamp sing-box prints
// after the level token ("ERROR[23446] [3470260918 1.40s] ...").
var singBoxUptimeRe = regexp.MustCompile(`^[A-Z]+\[(\d+)\]`)

// clientForDialFailure attributes a loopback dial-failure line to an
// underlay proxy client by its listener port. Unknown ports (the pilot's own
// inbounds, user tools) attribute to nothing and are ignored.
func (f *socks5UpstreamRejectLogFilter) clientForDialFailure(ctx *logFilterContext, msg string) (string, bool) {
	if ctx.source != events.SrcSingBox || len(f.proxyClientsByPort) == 0 {
		return "", false
	}
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	m := underlayDialFailureRe.FindStringSubmatch(clean)
	if len(m) != 2 {
		return "", false
	}
	port, err := strconv.Atoi(m[1])
	if err != nil {
		return "", false
	}
	client := strings.TrimSpace(f.proxyClientsByPort[port])
	if client == "" {
		return "", false
	}
	return client, true
}

// singBoxUptimeSeconds extracts the line's own uptime stamp, or -1 when the
// line carries none. The fail-closed early-arm burst window is measured in
// this clock: a host freeze that batches delivery of sparse failures cannot
// compress their uptime stamps into a fake burst.
func singBoxUptimeSeconds(msg string) int64 {
	clean := strings.TrimSpace(ansiSGRRe.ReplaceAllString(msg, ""))
	m := singBoxUptimeRe.FindStringSubmatch(clean)
	if len(m) != 2 {
		return -1
	}
	v, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return -1
	}
	return v
}

// clientForReject attributes a `socks5: request rejected` line to an underlay
// proxy client. Preferred path: correlate the connection ID with a recently
// observed `outbound/socks[<name>]` line (the same correlation
// localProxyFailureLogFilter uses for transport-EOF). Fallback: if the runner
// only knows one proxy client, attribute the burst to it — in practice the
// observed B73 trace was always Karing as the sole upstream. If neither
// works, we silently skip; an uncorrelated reject burst is preferable to a
// mis-targeted alert.
func (f *socks5UpstreamRejectLogFilter) clientForReject(ctx *logFilterContext, msg string, now time.Time) string {
	if connID := singBoxConnectionID(msg); connID != "" {
		if client, ok := ctx.proxyClientForConnection(connID, now); ok {
			return client
		}
	}
	if client := singleProxyClient(f.proxyClientsByPort); client != "" {
		return client
	}
	return ""
}

func singleProxyClient(byPort map[int]string) string {
	seen := ""
	for _, name := range byPort {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if seen != "" && seen != name {
			return ""
		}
		seen = name
	}
	return seen
}

// isSingBoxSocks5UpstreamReject matches both the raw sing-box ERROR line
// ("inbound/tun[...]: socks5: request rejected, code=1") and the wrapped DNS
// failure variant ("dns: exchange failed for ... socks5: request rejected,
// code=1"). The DNS filter already aggregates the wrapped variant — we only
// care about counting occurrences, not about ownership of the forwarding.
func isSingBoxSocks5UpstreamReject(src events.Source, msg string) bool {
	if src != events.SrcSingBox {
		return false
	}
	clean := strings.ToLower(ansiSGRRe.ReplaceAllString(msg, ""))
	return strings.Contains(clean, "socks5: request rejected, code=")
}

func socks5UpstreamRejectRuntimeAlert(client string, count int) events.ConfigFinding {
	name := displayClientName(client)
	return events.ConfigFinding{
		Level:  runtimeAlertLevelWarn,
		Field:  socks5UpstreamRejectField(client),
		Client: client,
		Message: fmt.Sprintf(
			"%s rejected %d upstream connections in last 5m", name, count),
		Suggestion: fmt.Sprintf(
			"check %s tunnel/endpoint health", name),
	}
}

func socks5UpstreamRejectClearAlert(client string) events.ConfigFinding {
	name := displayClientName(client)
	return events.ConfigFinding{
		Level:      0,
		Field:      socks5UpstreamRejectField(client),
		Client:     client,
		Message:    fmt.Sprintf("%s upstream rejection burst cleared", name),
		Suggestion: fmt.Sprintf("%s is no longer rejecting upstream socks5 connections", name),
	}
}

func socks5UpstreamRejectField(client string) string {
	return "underlay:" + client + ":rejects"
}
