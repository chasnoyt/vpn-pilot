// Package egressbridge is the watchdog-native HTTP proxy front (B111).
//
// A consumer (e.g. an HTTP(S)_PROXY client) points at Listen; each CONNECT is
// tunnelled to sing-box's HTTP inbound (Upstream) so traffic rides full
// vpn-pilot routing. A plain-HTTP proxy request (absolute http:// URL) rides
// the same kind of tunnel to the target's port: HTTP_PROXY is inherited by
// every process of the user, and a CONNECT-only front answered 501 to every
// app that fetches plain http:// through it (Ace Stream, 2026-10-21).
// The listener lives and dies with the watchdog, not with
// sing-box: a brief sing-box restart is ridden out by retrying the upstream
// dial up to HoldTimeout (readiness-hold-through). Past HoldTimeout the bridge
// fails closed — it returns 502 and never sends traffic any other way — unless
// a Fallback SOCKS5 underlay is configured for explicit fail-open continuity.
//
// Native Go on purpose: the bridge is meant to be transferable to a recipient
// who does not develop vpn-pilot (and has no node/daemon platform). See
// docs/dev/PLAN.EGRESS-BRIDGE.md.
package egressbridge

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

// Options configures a bridge run. Listen/Upstream are host:port. Fallback is
// an optional SOCKS5 underlay (host:port); empty means fail-closed. HoldTimeout
// is how long a CONNECT will ride out an unavailable upstream before giving up.
type Options struct {
	Listen      string
	Upstream    string
	Fallback    string
	HoldTimeout time.Duration

	// AllowFrom scopes non-loopback peers to these CIDRs (B120.b). Empty means
	// loopback only, which is what a 127.0.0.1 listener already enforces; it
	// starts mattering the moment the bridge binds a reachable address, since a
	// CONNECT front has no authentication of its own. Malformed entries are
	// rejected at config load; anything that still slips through here is
	// ignored rather than silently widening the scope.
	AllowFrom []string
}

const (
	upstreamDialTimeout = 2 * time.Second
	upstreamReadTimeout = 3 * time.Second
	holdRetryInterval   = 150 * time.Millisecond
	defaultHoldTimeout  = 3 * time.Second
)

type bridge struct {
	opts  Options
	log   zerolog.Logger
	bus   *events.Bus
	fails *failWatch
	allow []*net.IPNet

	// forward serves plain-HTTP proxy requests; transport dials every origin
	// through openTunnel, so they share CONNECT's upstream, hold-through,
	// fallback and failure accounting. One transport per bridge, never per
	// request: a per-call transport leaks its keep-alive pool.
	forward   *httputil.ReverseProxy
	transport *http.Transport
}

// publishAlert pushes a finding to the attention queue AND writes it to the
// log. Both are required, not belt-and-braces: the bus copy only reaches the
// in-memory TUI queue, so without the log line a burst leaves no trace in
// watchdog.log and nothing at all under --headless — the exact way B73's
// 223-line burst managed to leave no record of itself
// (.claude/rules/guards-recovery.md). failWatch owns the rate limiting, so
// neither side deduplicates here.
func (b *bridge) publishAlert(f events.ConfigFinding) {
	if b.bus != nil {
		b.bus.Publish(events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: f})
	}
	logger.ForwardRuntimeAlert(b.log, b.bus, f)
}

// Run starts the bridge on opts.Listen and blocks until ctx is cancelled or the
// listener fails. Returns the bind/serve error (e.g. the listen port is already
// held) so the caller can surface it.
func Run(ctx context.Context, opts Options, log zerolog.Logger, bus *events.Bus) error {
	ln, err := Listen(opts)
	if err != nil {
		return err
	}
	return Serve(ctx, ln, opts, log, bus)
}

// Listen binds the bridge listener without serving. Split from Run so the
// orchestrator's supervisor (B120.a) can tell "bind failed, retry with backoff"
// apart from "served and then died" and can clear its alert the moment a
// rebind succeeds — Run alone reports both failures as the same late error.
func Listen(opts Options) (net.Listener, error) {
	ln, err := net.Listen("tcp", opts.Listen)
	if err != nil {
		return nil, fmt.Errorf("egress bridge: listen %s: %w", opts.Listen, err)
	}
	return ln, nil
}

// Serve runs the bridge on an already-bound listener until ctx cancels or the
// server fails. Counterpart of Listen; nil error means clean shutdown.
func Serve(ctx context.Context, ln net.Listener, opts Options, log zerolog.Logger, bus *events.Bus) error {
	return serve(ctx, ln, opts, log, bus)
}

// serve runs the bridge on an already-bound listener. Split from Run so tests
// can inject a listener on an ephemeral port.
func serve(ctx context.Context, ln net.Listener, opts Options, log zerolog.Logger, bus *events.Bus) error {
	if opts.HoldTimeout <= 0 {
		opts.HoldTimeout = defaultHoldTimeout
	}
	b := &bridge{opts: opts, log: log, bus: bus, allow: parseAllowFrom(opts.AllowFrom)}
	// ln.Addr() rather than opts.Listen: tests bind an ephemeral port, and a
	// finding that names a port the consumer is not using is worse than none.
	b.fails = newFailWatch(ln.Addr().String(), opts.Upstream, opts.HoldTimeout, b.publishAlert)
	b.initForward()
	defer b.transport.CloseIdleConnections()

	// ReadHeaderTimeout / MaxHeaderBytes bound what an un-authenticated local
	// peer can pin per connection before it has sent a single valid CONNECT: a
	// dribbling header no longer holds a goroutine forever, and a runaway
	// header burns 64KB, not 1MB (the http.Server default). Established
	// tunnels are untouched — after Hijack the server's limits no longer
	// apply, deliberately: a CONNECT tunnel is long-lived by design.
	srv := &http.Server{
		Handler:           b,
		ReadHeaderTimeout: 10 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()

	logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("egress bridge: %s -> sing-box %s (%s)", ln.Addr(), opts.Upstream, b.failMode()))

	err := srv.Serve(ln)
	if ctx.Err() != nil {
		return nil // normal shutdown
	}
	return err
}

// parseAllowFrom turns the configured CIDR strings into matchers. Entries that
// do not parse are dropped: config validation already rejects them, and a
// typo that reached here must not be read as "allow everything".
func parseAllowFrom(cidrs []string) []*net.IPNet {
	var out []*net.IPNet
	for _, raw := range cidrs {
		_, network, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err != nil || network == nil {
			continue
		}
		out = append(out, network)
	}
	return out
}

// peerAllowed decides whether a peer may use the bridge. Loopback is always
// allowed — the local consumers are the reason the bridge exists, and a
// loopback bind is already scoped by the OS. Every other peer must match an
// AllowFrom CIDR; with no scope configured, nothing non-loopback gets in.
//
// This is the runtime half of B120.b; the load-time half (config
// validateBridgeScope) refuses a non-loopback listen that has no scope at all,
// so the two together mean a reachable bridge is never an open proxy.
func (b *bridge) peerAllowed(remoteAddr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		host = strings.TrimSpace(remoteAddr)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, network := range b.allow {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func (b *bridge) failMode() string {
	if b.opts.Fallback != "" {
		return "fallback " + b.opts.Fallback
	}
	return "fail-closed"
}

func (b *bridge) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !b.peerAllowed(r.RemoteAddr) {
		// No body worth writing: an out-of-scope peer gets the same answer for
		// every target, so the response carries no information about what this
		// machine can reach.
		http.Error(w, "forbidden", http.StatusForbidden)
		b.log.Warn().Str("peer", r.RemoteAddr).Msg("egress bridge: refused out-of-scope peer (egress_bridge.allow_from)")
		return
	}
	if r.Method != http.MethodConnect {
		b.handleForward(w, r)
		return
	}
	b.handleConnect(w, r)
}

// initForward builds the plain-HTTP half. Proxy is nil on purpose: the
// watchdog may itself inherit HTTP_PROXY pointing back at a front, and an
// env-derived proxy here would loop a request through the bridges.
func (b *bridge) initForward() {
	b.transport = &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return b.openTunnel(ctx, addr)
		},
		// Pass the client's Accept-Encoding through untouched instead of
		// negotiating gzip on its behalf and unpacking the body.
		DisableCompression:  true,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
	}
	b.forward = &httputil.ReverseProxy{
		// Rewrite (not Director) so no X-Forwarded-* headers are added: the
		// origin must not learn the loopback address of the consumer. Out
		// already carries the absolute URL and the hop-by-hop headers
		// (Proxy-Connection, Proxy-Authorization, ...) are already stripped.
		Rewrite:       func(*httputil.ProxyRequest) {},
		Transport:     b.transport,
		FlushInterval: -1,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "egress upstream unavailable", http.StatusBadGateway)
		},
	}
}

// handleForward serves a plain-HTTP proxy request (absolute-form http:// URL).
// Anything else that is not CONNECT — an origin-form request sent straight to
// the port, an https:// URL the proxy would have to encrypt itself — keeps the
// 501: this front never terminates TLS.
func (b *bridge) handleForward(w http.ResponseWriter, r *http.Request) {
	if r.URL == nil || !r.URL.IsAbs() || r.URL.Scheme != "http" || r.URL.Host == "" {
		http.Error(w, "this is a proxy; use HTTP CONNECT or an absolute http:// URL", http.StatusNotImplemented)
		return
	}
	b.forward.ServeHTTP(w, r)
}

func (b *bridge) handleConnect(w http.ResponseWriter, r *http.Request) {
	target := r.Host // for CONNECT r.Host is the host:port the client wants

	// Establish the upstream BEFORE hijacking, so a failure can still be
	// reported as a clean HTTP error.
	upstream, err := b.openTunnel(r.Context(), target)
	if err != nil {
		// Fail closed: no upstream, no leak.
		http.Error(w, "egress upstream unavailable", http.StatusBadGateway)
		return
	}
	defer upstream.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufrw, hjErr := hj.Hijack()
	if hjErr != nil {
		return
	}
	defer clientConn.Close()

	if _, err := bufrw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := bufrw.Flush(); err != nil {
		return
	}

	// Client reads must go through bufrw (it may hold buffered bytes); writes go
	// to the raw conn. Upstream is already a plain conn (its CONNECT response was
	// drained in dialUpstream).
	client := &readWriteCloser{r: bufrw, w: clientConn, c: clientConn}
	biCopy(client, upstream)
}

// openTunnel is the one way out for both request kinds: a tunnel to target
// through sing-box (riding out a restart up to HoldTimeout), the fallback
// underlay when one is configured, otherwise an error — fail closed.
func (b *bridge) openTunnel(ctx context.Context, target string) (net.Conn, error) {
	upstream, err := b.dialUpstream(ctx, target)
	if err != nil && b.opts.Fallback != "" {
		upstream, err = b.dialFallback(ctx, target)
		if err == nil {
			logger.Forward(b.log, b.bus, events.LvlDebug, events.SrcSupervisor, "",
				fmt.Sprintf("egress bridge: %s via fallback (sing-box unavailable)", target))
		}
	}
	if err != nil || upstream == nil {
		// The per-request line stays at debug: a blackout produces dozens of
		// these per second (62 inside 2s on 2026-07-30), so promoting it
		// verbatim would trade an invisible signal for an unreadable one. The
		// rate-based finding below is the one a human is meant to read; this
		// line survives as the forensic record of which targets died when.
		logger.Forward(b.log, b.bus, events.LvlDebug, events.SrcSupervisor, "",
			fmt.Sprintf("egress bridge: %s failed closed (upstream unavailable)", target))
		b.fails.noteFailure(target)
		if err == nil {
			err = fmt.Errorf("egress bridge: no upstream for %s", target)
		}
		return nil, err
	}
	// Reaching an upstream is the only evidence of recovery this bridge ever
	// gets, so it is also what drains the finding.
	b.fails.noteSuccess()
	return upstream, nil
}

// dialUpstream retries the nested HTTP-CONNECT to sing-box until HoldTimeout,
// so a short sing-box restart window is ridden out transparently.
func (b *bridge) dialUpstream(ctx context.Context, target string) (net.Conn, error) {
	deadline := time.Now().Add(b.opts.HoldTimeout)
	var lastErr error
	for {
		conn, err := b.connectViaUpstream(ctx, target)
		if err == nil {
			return conn, nil
		}
		lastErr = err
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil, lastErr
		}
		wait := holdRetryInterval
		if wait > remaining {
			wait = remaining
		}
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// connectViaUpstream opens one nested HTTP CONNECT through sing-box's HTTP
// inbound and returns the established tunnel conn.
func (b *bridge) connectViaUpstream(ctx context.Context, target string) (net.Conn, error) {
	d := net.Dialer{Timeout: upstreamDialTimeout}
	c, err := d.DialContext(ctx, "tcp", b.opts.Upstream)
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
	if _, err := c.Write([]byte(req)); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetReadDeadline(time.Now().Add(upstreamReadTimeout))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		c.Close()
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		c.Close()
		return nil, fmt.Errorf("upstream CONNECT status %d", resp.StatusCode)
	}
	_ = c.SetReadDeadline(time.Time{})
	// br may hold bytes read past the headers; route reads through it.
	return &bufferedConn{Conn: c, r: br}, nil
}

// bufferedConn is a net.Conn whose reads drain a bufio.Reader first — the
// upstream's CONNECT reply was parsed through it, so it may hold tunnel bytes.
// A full net.Conn (not just a ReadWriteCloser) so http.Transport can dial it.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// dialFallback tunnels through a SOCKS5 underlay (opt-in fail-open).
func (b *bridge) dialFallback(ctx context.Context, target string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("invalid SOCKS5 destination port %q", portStr)
	}
	if len(host) > 255 {
		return nil, fmt.Errorf("hostname too long for SOCKS5")
	}
	d := net.Dialer{Timeout: upstreamDialTimeout}
	c, err := d.DialContext(ctx, "tcp", b.opts.Fallback)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	// Greeting: VER=5, one method, NO-AUTH.
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		c.Close()
		return nil, err
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(c, greet); err != nil {
		c.Close()
		return nil, err
	}
	if greet[0] != 0x05 || greet[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 no-auth rejected")
	}
	// CONNECT, ATYP=domain.
	reqHdr := []byte{0x05, 0x01, 0x00, 0x03, byte(len(host))}
	reqHdr = append(reqHdr, host...)
	reqHdr = append(reqHdr, byte(port>>8), byte(port&0xff))
	if _, err := c.Write(reqHdr); err != nil {
		c.Close()
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		c.Close()
		return nil, err
	}
	if head[0] != 0x05 || head[1] != 0x00 {
		c.Close()
		return nil, fmt.Errorf("SOCKS5 connect reply=%d", head[1])
	}
	var bndLen int
	switch head[3] {
	case 0x01:
		bndLen = 4 + 2
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			c.Close()
			return nil, err
		}
		bndLen = int(l[0]) + 2
	case 0x04:
		bndLen = 16 + 2
	default:
		c.Close()
		return nil, fmt.Errorf("SOCKS5 unknown atyp %d", head[3])
	}
	if _, err := io.CopyN(io.Discard, c, int64(bndLen)); err != nil {
		c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// readWriteCloser splits read/write/close across sources so a hijacked client
// (read via its buffered reader, write/close via the raw conn) and an upstream
// (read via its buffered reader) present a single net.Conn-ish surface to
// biCopy.
type readWriteCloser struct {
	r io.Reader
	w io.Writer
	c io.Closer
}

func (rw *readWriteCloser) Read(p []byte) (int, error)  { return rw.r.Read(p) }
func (rw *readWriteCloser) Write(p []byte) (int, error) { return rw.w.Write(p) }
func (rw *readWriteCloser) Close() error                { return rw.c.Close() }

// biCopy pipes two connections until either side ends, then closes both so the
// other copy unblocks.
func biCopy(a, b io.ReadWriteCloser) {
	go func() {
		_, _ = io.Copy(a, b)
		a.Close()
		b.Close()
	}()
	_, _ = io.Copy(b, a)
	a.Close()
	b.Close()
}
