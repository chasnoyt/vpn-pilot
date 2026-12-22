package egress

// Direct-egress canary probe — "what happens to an app that ignores the proxy".
//
// On a proxy-only pilot stack (no TUN capture of the default route) an app
// that does not honour HTTP(S)_PROXY — bare Node fetch(), curl --noproxy, a
// JVM without -Dhttp.proxyHost — dials out directly, and on a machine where
// direct egress is dead it fails with an opaque per-app DNS timeout / 502.
// That symptom class keeps recurring (WSL2/B114, pxpipe 2026-07-04) and is
// invisible to the sing-box log pipeline: traffic that bypasses pilot never
// reaches sing-box, so the egress-failures panel cannot see it BY DESIGN.
//
// DirectProber measures the machine property instead of the app: a system
// DNS resolve (getaddrinfo — the same path unproxied apps take on Windows)
// plus a plain TCP dial of a neutral canary host, both deliberately WITHOUT
// any proxy. The result names the baseline: "unproxied apps have internet" or
// "unproxied apps are dead (dns-timeout)". Note the scope: single
// destinations may be unreachable while the neutral canary still answers —
// the probe answers "is there baseline direct connectivity", not "is every
// host reachable directly".
//
// When pilot's TUN owns the default route the prober's own dial is captured
// by the TUN like any other app's — which is exactly the semantics wanted:
// the probe always experiences what a proxy-ignorant app would.
//
// Observation-only: never blocks traffic, mutates clients, or changes routing.

import (
	"context"
	"errors"
	"net"
	"syscall"
	"time"

	"singbox-watchdog/internal/events"
)

const (
	// DefaultDirectHost is the neutral canary dialled by the probe. gstatic is
	// built for connectivity checks, anycast-close everywhere, and rarely
	// filtered — a dead canary therefore means "direct egress is
	// dead", not "this one site is blocked".
	DefaultDirectHost    = "www.gstatic.com:443"
	DefaultDirectTimeout = 5 * time.Second
)

// Direct-egress failure classes carried in DirectResult.Cause /
// events.DirectEgressInfo.Cause.
const (
	DirectCauseDNSTimeout = "dns-timeout"
	DirectCauseDNSError   = "dns-error"
	DirectCauseTCPTimeout = "tcp-timeout"
	DirectCauseTCPRefused = "tcp-refused"
	DirectCauseTCPError   = "tcp-error"
)

// DirectResult is the outcome of one direct-egress probe. Alive()==false
// means an app ignoring HTTP(S)_PROXY has no internet on this host right now.
type DirectResult struct {
	Host  string // canary "host:port" probed
	DNSOK bool
	TCPOK bool
	Cause string // one of the DirectCause* classes; "" when alive
	Err   string // short underlying error; "" when alive
	At    time.Time
}

// Alive reports whether both stages (system DNS resolve, plain TCP dial)
// succeeded.
func (r DirectResult) Alive() bool { return r.DNSOK && r.TCPOK }

// ToEvent projects the result onto the plain-data events shape.
func (r DirectResult) ToEvent() events.DirectEgressInfo {
	return events.DirectEgressInfo{
		Host:  r.Host,
		DNSOK: r.DNSOK,
		TCPOK: r.TCPOK,
		Cause: r.Cause,
		Err:   r.Err,
		At:    r.At,
	}
}

// DirectProber performs single-shot direct-egress probes. Reusable across
// calls and goroutine-safe (both seams are stateless).
type DirectProber struct {
	Host    string        // canary "host:port"
	Timeout time.Duration // per-stage budget (DNS and TCP each)

	// Seams for tests. Defaults: net.DefaultResolver (system resolver — on
	// Windows the getaddrinfo path, matching what unproxied apps do) and a
	// plain net.Dialer (never consults HTTP(S)_PROXY by construction).
	resolve func(ctx context.Context, host string) ([]net.IPAddr, error)
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

// NewDirectProber builds a prober with default seams. Empty host / non-positive
// timeout select the package defaults.
func NewDirectProber(host string, timeout time.Duration) *DirectProber {
	if host == "" {
		host = DefaultDirectHost
	}
	if timeout <= 0 {
		timeout = DefaultDirectTimeout
	}
	d := &net.Dialer{}
	return &DirectProber{
		Host:    host,
		Timeout: timeout,
		resolve: func(ctx context.Context, h string) ([]net.IPAddr, error) {
			return net.DefaultResolver.LookupIPAddr(ctx, h)
		},
		dial: d.DialContext,
	}
}

// Probe runs one DNS-resolve + TCP-dial round. Always returns a populated
// DirectResult (At set; Cause/Err set on failure); never panics on a bare
// hostname without port (port defaults to 443).
func (p *DirectProber) Probe(ctx context.Context) DirectResult {
	host, port, err := net.SplitHostPort(p.Host)
	if err != nil {
		host, port = p.Host, "443"
	}
	res := DirectResult{Host: net.JoinHostPort(host, port), At: time.Now()}

	dnsCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	addrs, err := p.resolve(dnsCtx, host)
	cancel()
	if err != nil || len(addrs) == 0 {
		res.Cause = DirectCauseDNSError
		if isTimeoutErr(err) {
			res.Cause = DirectCauseDNSTimeout
		}
		res.Err = "no addresses returned"
		if err != nil {
			res.Err = shortErrText(err)
		}
		return res
	}
	res.DNSOK = true

	dialCtx, cancel := context.WithTimeout(ctx, p.Timeout)
	conn, err := p.dial(dialCtx, "tcp", net.JoinHostPort(pickDirectAddr(addrs), port))
	cancel()
	if err != nil {
		switch {
		case isTimeoutErr(err):
			res.Cause = DirectCauseTCPTimeout
		case errors.Is(err, syscall.ECONNREFUSED):
			res.Cause = DirectCauseTCPRefused
		default:
			res.Cause = DirectCauseTCPError
		}
		res.Err = shortErrText(err)
		return res
	}
	_ = conn.Close()
	res.TCPOK = true
	return res
}

// pickDirectAddr prefers an IPv4 address so a v6-less direct stack does not
// read as dead just because the resolver listed AAAA first.
func pickDirectAddr(addrs []net.IPAddr) string {
	for _, a := range addrs {
		if a.IP.To4() != nil {
			return a.IP.String()
		}
	}
	return addrs[0].IP.String()
}

// isTimeoutErr covers both net.Error timeouts and context deadline expiry.
func isTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}

// shortErrText bounds an error string for event/log payloads.
func shortErrText(err error) string {
	const max = 140
	s := err.Error()
	if len(s) > max {
		return s[:max-1] + "…"
	}
	return s
}
