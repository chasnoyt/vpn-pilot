// Package egress provides observation-only egress visibility: it reports the
// public IP/country/ASN as seen from the watchdog process (which routes through
// sing-box's TUN by virtue of strict_route + split-/1 default), and probes
// IPv6 leakage. It never blocks traffic, mutates clients, or changes routing
// state.
package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"singbox-watchdog/internal/events"
)

const (
	defaultPrimaryURL = "https://ipinfo.io/json"
	defaultV6URL      = "https://api6.ipify.org"
	defaultUserAgent  = "singbox-watchdog/egress-monitor"
	defaultTimeout    = 5 * time.Second
)

// Info is the snapshot returned by Lookup. All fields are best-effort; on
// failure Err carries a short cause string and the rest stays zero.
type Info struct {
	IP          string // public IPv4 as seen via TUN
	IP6         string // public IPv6 as seen via TUN; non-empty often signals leak when v6 not configured
	CountryCode string // ISO-3166-1 alpha-2, e.g. "DE"
	Region      string
	City        string
	Org         string // organisation name without "ASxxx " prefix
	ASN         string // "AS24940"
	Hostname    string // reverse hostname (when provider returns it)
	At          time.Time
	Err         string
}

// IsZero reports whether i carries no meaningful payload.
func (i Info) IsZero() bool {
	return i.IP == "" && i.IP6 == "" && i.Err == ""
}

// Summary returns a one-line "203.0.113.67 - Hetzner / DE" string for TUI.
func (i Info) Summary() string {
	if i.IP == "" && i.Err != "" {
		return "lookup error: " + i.Err
	}
	parts := []string{}
	if i.IP != "" {
		parts = append(parts, i.IP)
	}
	if i.Org != "" {
		parts = append(parts, i.Org)
	}
	if i.CountryCode != "" {
		parts = append(parts, i.CountryCode)
	}
	if len(parts) == 0 {
		return "(no egress data yet)"
	}
	return strings.Join(parts, " - ")
}

// Lookuper performs single-shot egress probes. Reusable across calls; the
// HTTP clients are goroutine-safe.
type Lookuper struct {
	HTTPClient *http.Client // the IPv4/metadata request
	V6Client   *http.Client // the IPv6 leak probe
	PrimaryURL string
	V6URL      string
	UserAgent  string
}

// NewLookuper builds a Lookuper with default endpoints.
func NewLookuper(timeout time.Duration) *Lookuper {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	return &Lookuper{
		HTTPClient: directClient("tcp4", timeout),
		V6Client:   directClient("tcp6", timeout),
		PrimaryURL: defaultPrimaryURL,
		V6URL:      defaultV6URL,
		UserAgent:  defaultUserAgent,
	}
}

// directClient connects over one address family and never through a proxy. The
// default transport follows HTTP(S)_PROXY: the answer would then describe the
// proxy's exit, and an IPv6-capable proxy would read as an IPv6 leak of this host.
// Each probe opens its own connection, so it takes the route in effect now.
func directClient(network string, timeout time.Duration) *http.Client {
	dialer := &net.Dialer{Timeout: timeout}
	return &http.Client{Timeout: timeout, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout: timeout,
		DisableKeepAlives:   true,
	}}
}

// Lookup runs both the primary IPv4/metadata request and the IPv6 leak probe
// concurrently, then assembles a single Info. Always returns a populated
// Info (At set, Err set on full failure); never returns nil.
func (l *Lookuper) Lookup(ctx context.Context) Info {
	type primaryResult struct {
		info Info
		err  error
	}
	type v6Result struct {
		ip  string
		err error
	}

	primaryCh := make(chan primaryResult, 1)
	v6Ch := make(chan v6Result, 1)

	go func() {
		info, err := l.fetchPrimary(ctx)
		primaryCh <- primaryResult{info: info, err: err}
	}()
	go func() {
		ip, err := l.fetchV6(ctx)
		v6Ch <- v6Result{ip: ip, err: err}
	}()

	pr := <-primaryCh
	v6 := <-v6Ch

	out := pr.info
	out.At = time.Now()
	if pr.err != nil && out.Err == "" {
		out.Err = shortError(pr.err)
	}
	if v6.err == nil {
		out.IP6 = v6.ip
	}
	return out
}

func (l *Lookuper) fetchPrimary(ctx context.Context) (Info, error) {
	body, err := l.fetch(ctx, l.HTTPClient, l.PrimaryURL)
	if err != nil {
		return Info{}, err
	}
	return parseIPInfoJSON(body)
}

func (l *Lookuper) fetchV6(ctx context.Context) (string, error) {
	body, err := l.fetch(ctx, l.V6Client, l.V6URL)
	if err != nil {
		return "", err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || !ip.Is6() || ip.Is4In6() {
		return "", errors.New("the v6 probe did not answer with an IPv6 address")
	}
	return ip.String(), nil
}

func (l *Lookuper) fetch(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	if l.UserAgent != "" {
		req.Header.Set("User-Agent", l.UserAgent)
	}
	req.Header.Set("Accept", "application/json, text/plain")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	if err != nil {
		return nil, err
	}
	return body, nil
}

// parseIPInfoJSON parses an ipinfo.io-style JSON payload. The same shape is
// also returned by ipapi.co and other forgiving providers.
func parseIPInfoJSON(body []byte) (Info, error) {
	var p struct {
		IP       string `json:"ip"`
		Hostname string `json:"hostname"`
		City     string `json:"city"`
		Region   string `json:"region"`
		Country  string `json:"country"`
		Loc      string `json:"loc"`
		Org      string `json:"org"`
		Postal   string `json:"postal"`
		Timezone string `json:"timezone"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return Info{Err: "parse: " + err.Error()}, err
	}
	info := Info{
		IP:          strings.TrimSpace(p.IP),
		Hostname:    strings.TrimSpace(p.Hostname),
		City:        strings.TrimSpace(p.City),
		Region:      strings.TrimSpace(p.Region),
		CountryCode: strings.ToUpper(strings.TrimSpace(p.Country)),
	}
	org := strings.TrimSpace(p.Org)
	if org != "" {
		if idx := strings.IndexByte(org, ' '); idx > 0 && strings.HasPrefix(org, "AS") {
			info.ASN = org[:idx]
			info.Org = strings.TrimSpace(org[idx+1:])
		} else {
			info.Org = org
		}
	}
	if info.IP == "" {
		return info, errors.New("primary response had no ip")
	}
	return info, nil
}

func shortError(err error) string {
	if err == nil {
		return ""
	}
	s := err.Error()
	if len(s) > 160 {
		s = s[:160] + "..."
	}
	return s
}

// ToEvent converts Info into the wire-level events.EgressInfo struct.
func (i Info) ToEvent() events.EgressInfo {
	return events.EgressInfo{
		IP:          i.IP,
		IP6:         i.IP6,
		CountryCode: i.CountryCode,
		Region:      i.Region,
		City:        i.City,
		Org:         i.Org,
		ASN:         i.ASN,
		Hostname:    i.Hostname,
		At:          i.At,
		Err:         i.Err,
	}
}

// FromEvent is the inverse of ToEvent.
func FromEvent(e events.EgressInfo) Info {
	return Info{
		IP:          e.IP,
		IP6:         e.IP6,
		CountryCode: e.CountryCode,
		Region:      e.Region,
		City:        e.City,
		Org:         e.Org,
		ASN:         e.ASN,
		Hostname:    e.Hostname,
		At:          e.At,
		Err:         e.Err,
	}
}
