package probe

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/routediag"
	"singbox-watchdog/internal/vpnconfig"
)

const (
	publicTCPHost  = "1.1.1.1:443"
	publicDNSName  = "cloudflare.com"
	publicHTTPSURL = "https://www.gstatic.com/generate_204"
)

func Run(ctx context.Context, cfg *config.Config, profile string) []events.ConfigFinding {
	if cfg == nil || !cfg.Probes.Enabled {
		return nil
	}
	timeout := cfg.Probes.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	var out []events.ConfigFinding
	snap, err := routediag.LiveSnapshot(ctx, timeout)
	if err != nil {
		out = append(out, finding(1, "probes.route", "", "route ownership snapshot failed: "+err.Error(),
			"run from an elevated shell and refresh diagnostics; network probes will continue with reduced route context"))
	} else {
		for _, f := range routediag.Analyze(cfg, profile, snap) {
			out = append(out, finding(events.Severity(f.Level), "probes."+f.Field, f.Client, f.Message, f.Suggestion))
		}
	}

	access := buildAccessPlan(cfg)
	if cfg.Probes.DiscoverFromVPNConfigs {
		profiles := vpnconfig.Discover()
		out = append(out, discoveryFindings(profiles)...)
		access.mergeDiscovery(profiles)
	}

	out = append(out, runEndToEnd(ctx, cfg, access, timeout)...)
	out = append(out, runClientProbes(ctx, cfg, profile, access, timeout)...)
	return out
}

type accessPlan struct {
	publicInternet bool
	domains        []string
	urls           []string
	hosts          []string
	cidrs          []string
}

func buildAccessPlan(cfg *config.Config) accessPlan {
	a := cfg.Probes.Access
	p := accessPlan{
		publicInternet: a.PublicInternet,
		domains:        normalizeDomains(a.Corporate.Domains),
		urls:           uniqueStrings(a.Corporate.URLs),
	}
	for _, raw := range a.Corporate.IPs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			p.cidrs = append(p.cidrs, raw)
		} else {
			p.hosts = append(p.hosts, raw)
		}
	}
	if !p.publicInternet && len(p.domains) == 0 && len(p.urls) == 0 && len(p.hosts) == 0 && len(p.cidrs) == 0 {
		p.publicInternet = true
	}
	return p
}

func (p *accessPlan) mergeDiscovery(profiles []vpnconfig.Profile) {
	for _, prof := range profiles {
		p.domains = append(p.domains, prof.Domains...)
		for _, route := range prof.Routes {
			if strings.Contains(route, "/") {
				p.cidrs = append(p.cidrs, route)
			} else {
				p.hosts = append(p.hosts, route)
			}
		}
	}
	p.domains = normalizeDomains(p.domains)
	p.hosts = uniqueStrings(p.hosts)
	p.cidrs = uniqueStrings(p.cidrs)
}

func discoveryFindings(profiles []vpnconfig.Profile) []events.ConfigFinding {
	if len(profiles) == 0 {
		return []events.ConfigFinding{finding(0, "probes.discovery", "", "no OpenVPN/AnyConnect profile hints found", "")}
	}
	out := make([]events.ConfigFinding, 0, len(profiles))
	for _, p := range profiles {
		parts := []string{}
		if len(p.Domains) > 0 {
			parts = append(parts, fmt.Sprintf("domains=%s", strings.Join(p.Domains, ",")))
		}
		if len(p.Routes) > 0 {
			parts = append(parts, fmt.Sprintf("routes=%s", strings.Join(p.Routes, ",")))
		}
		if len(p.Remotes) > 0 {
			parts = append(parts, fmt.Sprintf("remotes=%d", len(p.Remotes)))
		}
		detail := strings.Join(parts, "; ")
		if detail == "" {
			detail = "no routing hints"
		}
		out = append(out, finding(0, "probes.discovery", "", fmt.Sprintf("found %s profile %q (%s)", p.Type, p.Path, detail), ""))
	}
	return out
}

func runEndToEnd(ctx context.Context, cfg *config.Config, access accessPlan, timeout time.Duration) []events.ConfigFinding {
	var out []events.ConfigFinding
	if access.publicInternet {
		if err := tcpDial(ctx, publicTCPHost, timeout, nil); err != nil {
			out = append(out, finding(1, "probes.e2e.public_tcp", "", "public TCP probe failed: "+err.Error(), "check sing-box route.final, client availability, and local firewall policy"))
		} else {
			out = append(out, finding(0, "probes.e2e.public_tcp", "", "public TCP probe reached "+publicTCPHost, ""))
		}
		if cfg.Probes.Level == config.ProbeLevelFull {
			if err := lookup(ctx, publicDNSName, timeout); err != nil {
				out = append(out, finding(1, "probes.e2e.public_dns", "", "public DNS probe failed: "+err.Error(), "check DNS policy and sing-box DNS rules"))
			} else {
				out = append(out, finding(0, "probes.e2e.public_dns", "", "public DNS resolved "+publicDNSName, ""))
			}
			if status, err := httpsProbe(ctx, publicHTTPSURL, timeout, nil); err != nil {
				out = append(out, finding(1, "probes.e2e.public_https", "", "public HTTPS probe failed: "+err.Error(), "check HTTP interception, TLS policy, and client route reachability"))
			} else {
				out = append(out, finding(statusLevel(status), "probes.e2e.public_https", "", fmt.Sprintf("public HTTPS reached %s with status %d", publicHTTPSURL, status), ""))
			}
		}
	}
	for _, domain := range access.domains {
		if err := lookup(ctx, domain, timeout); err != nil {
			out = append(out, finding(1, "probes.e2e.dns", "", fmt.Sprintf("DNS lookup for %q failed: %v", domain, err), "check corporate DNS routing or add an explicit dns.rules entry in auto mode"))
		} else {
			out = append(out, finding(0, "probes.e2e.dns", "", fmt.Sprintf("DNS lookup for %q resolved", domain), ""))
		}
		if cfg.Probes.Level == config.ProbeLevelFull {
			u := "https://" + domain + "/"
			if status, err := httpsProbe(ctx, u, timeout, nil); err != nil {
				out = append(out, finding(1, "probes.e2e.https", "", fmt.Sprintf("HTTPS probe for %q failed: %v", domain, err), "verify this domain is expected to answer HTTPS from the active profile"))
			} else {
				out = append(out, finding(statusLevel(status), "probes.e2e.https", "", fmt.Sprintf("HTTPS probe for %q reached status %d", domain, status), ""))
			}
		}
	}
	for _, rawURL := range access.urls {
		if cfg.Probes.Level != config.ProbeLevelFull {
			continue
		}
		status, err := httpsProbe(ctx, rawURL, timeout, nil)
		if err != nil {
			out = append(out, finding(1, "probes.e2e.https", "", fmt.Sprintf("HTTPS probe for %q failed: %v", rawURL, err), "verify route rules and that the site is expected to answer from this profile"))
		} else {
			out = append(out, finding(statusLevel(status), "probes.e2e.https", "", fmt.Sprintf("HTTPS probe for %q reached status %d", rawURL, status), ""))
		}
	}
	for _, cidr := range access.cidrs {
		out = append(out, finding(0, "probes.access.cidr", "", fmt.Sprintf("CIDR hint %q is used for route diagnostics; no single host probe was inferred", cidr), "add a domain/url or concrete IP if this network needs an active reachability probe"))
	}
	return out
}

func runClientProbes(ctx context.Context, cfg *config.Config, profile string, access accessPlan, timeout time.Duration) []events.ConfigFinding {
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	members, ok := cfg.Profiles[profile]
	if !ok {
		return nil
	}
	var out []events.ConfigFinding
	target := firstTCPHost(access)
	for _, name := range members {
		spec := cfg.Clients[name]
		switch spec.Type {
		case config.TypeProxy:
			proxyAddr := "127.0.0.1:" + strconv.Itoa(spec.Port)
			if err := proxyConnect(ctx, proxyAddr, target, timeout); err != nil {
				out = append(out, finding(1, "probes.clients."+name+".proxy_connect", name,
					fmt.Sprintf("proxy client CONNECT via %s to %s failed: %v", proxyAddr, target, err),
					"check the local proxy port, proxy protocol, and the native client connection state"))
			} else {
				out = append(out, finding(0, "probes.clients."+name+".proxy_connect", name,
					fmt.Sprintf("proxy client CONNECT via %s reached %s", proxyAddr, target), ""))
				// Data-plane probe (full level): a proxy can ACCEPT a CONNECT yet
				// not relay traffic — its upstream node/VPS egress is dead. A real
				// GET through the proxy distinguishes "accepts CONNECT but does not
				// relay" (control plane up, data plane dead) from a healthy underlay.
				// Alert-only: switching the node is the user's call.
				if cfg.Probes.Level == config.ProbeLevelFull {
					if err := proxyRelay(ctx, proxyAddr, timeout); err != nil {
						out = append(out, finding(1, "probes.clients."+name+".relay", name,
							fmt.Sprintf("%s accepts CONNECT but is not relaying traffic to the internet (tunnel up, upstream egress dead): %v", name, err),
							"switch "+name+"'s active node or check its upstream proxy endpoint; sing-box and routing are healthy"))
					} else {
						out = append(out, finding(0, "probes.clients."+name+".relay", name,
							fmt.Sprintf("%s relays end-to-end traffic to the internet", name), ""))
					}
				}
			}
		case config.TypeTunnel:
			localIP, err := adapterIP(spec.Adapter)
			if err != nil {
				out = append(out, finding(1, "probes.clients."+name+".adapter_bound", name,
					fmt.Sprintf("adapter-bound probe cannot find usable IP for %q: %v", spec.Adapter, err),
					"reconnect the tunnel client or check the configured adapter name"))
				continue
			}
			if err := tcpDial(ctx, target, timeout, &net.TCPAddr{IP: localIP}); err != nil {
				out = append(out, finding(1, "probes.clients."+name+".adapter_bound", name,
					fmt.Sprintf("adapter-bound TCP from %s to %s failed: %v", localIP, target, err),
					"verify split-route policy and that this target should be reachable through the tunnel adapter"))
			} else {
				out = append(out, finding(0, "probes.clients."+name+".adapter_bound", name,
					fmt.Sprintf("adapter-bound TCP from %s reached %s", localIP, target), ""))
			}
		}
	}
	return out
}

func firstTCPHost(access accessPlan) string {
	for _, h := range access.hosts {
		if net.ParseIP(h) != nil {
			return net.JoinHostPort(h, "443")
		}
		if strings.Contains(h, ":") {
			return h
		}
	}
	for _, d := range access.domains {
		return net.JoinHostPort(d, "443")
	}
	return publicTCPHost
}

func tcpDial(ctx context.Context, address string, timeout time.Duration, local *net.TCPAddr) error {
	d := net.Dialer{Timeout: timeout, LocalAddr: local}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return err
	}
	return conn.Close()
}

func lookup(ctx context.Context, name string, timeout time.Duration) error {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(cctx, name)
	return err
}

func httpsProbe(ctx context.Context, rawURL string, timeout time.Duration, local *net.TCPAddr) (int, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, err
	}
	if u.Scheme == "" {
		u.Scheme = "https"
	}
	if u.Host == "" {
		u.Host = u.Path
		u.Path = "/"
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // reachability, not trust validation
		// One-shot probe on a per-call Transport: keep-alive would park the
		// conn in this (immediately orphaned) idle pool, where its
		// readLoop/writeLoop goroutines pin it against GC for as long as the
		// peer keeps the socket open. With a 30s probe loop that accumulated
		// 7.4k conns / 15k goroutines / a GC death-spiral at GOMEMLIMIT
		// (incident 2026-07-18). Close the conn with the response instead.
		DisableKeepAlives: true,
		DialContext: (&net.Dialer{
			Timeout:   timeout,
			LocalAddr: local,
		}).DialContext,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "singbox-watchdog-probe/1")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	return resp.StatusCode, nil
}

// Relay probe target: fetched THROUGH the proxy to confirm the data plane
// actually relays, not merely that a CONNECT is accepted. Plain HTTP :80 to a
// stable 204 endpoint — a dead upstream EOFs the response read, the exact
// "accepts CONNECT but does not relay" signature we want to catch. Package-level
// vars so tests can repoint them at a local server.
var (
	relayProbeTarget = "www.gstatic.com:80"
	relayProbeHost   = "www.gstatic.com"
	relayProbePath   = "/generate_204"
)

// proxyConnect verifies the local proxy port accepts a CONNECT to target —
// control-plane reachability only. proxyRelay checks the data plane.
func proxyConnect(ctx context.Context, proxyAddr, target string, timeout time.Duration) error {
	conn, err := proxyDial(ctx, proxyAddr, target, timeout)
	if err != nil {
		return err
	}
	return conn.Close()
}

// proxyRelay opens a tunnel to relayProbeTarget through the proxy and performs a
// real HTTP GET over it, requiring a genuine response. It is the data-plane
// counterpart to proxyConnect: proxyConnect succeeding (control plane up) while
// proxyRelay fails (EOF / no response) means the proxy accepts CONNECTs but its
// upstream is not relaying traffic. Real-protocol probe per B16 (probe protocol
// = service protocol) — a bare CONNECT cannot tell a live relay from a dead one.
func proxyRelay(ctx context.Context, proxyAddr string, timeout time.Duration) error {
	conn, err := proxyDial(ctx, proxyAddr, relayProbeTarget, timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := "GET " + relayProbePath + " HTTP/1.1\r\nHost: " + relayProbeHost +
		"\r\nUser-Agent: singbox-watchdog-probe/1\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodGet})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512))
	if resp.StatusCode < 200 || resp.StatusCode >= 400 {
		return fmt.Errorf("relay probe got HTTP %d", resp.StatusCode)
	}
	return nil
}

// proxyDial opens a tunnel to target through the local proxy and returns the
// live connection (caller owns it). SOCKS5 is tried first — the underlay proxy
// clients we probe are SOCKS5 — then HTTP CONNECT.
func proxyDial(ctx context.Context, proxyAddr, target string, timeout time.Duration) (net.Conn, error) {
	if conn, err := socks5Dial(ctx, proxyAddr, target, timeout); err == nil {
		return conn, nil
	}
	return httpConnectDial(ctx, proxyAddr, target, timeout)
}

func socks5Dial(ctx context.Context, proxyAddr, target string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, err
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, err
	}
	if buf[0] != 0x05 || buf[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 no-auth handshake rejected")
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	req := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, fmt.Errorf("target host too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	req = append(req, byte(port>>8), byte(port))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return nil, err
	}
	if head[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 CONNECT reply code %d", head[1])
	}
	switch head[3] {
	case 0x01:
		_, err = io.ReadFull(conn, make([]byte, 6))
	case 0x03:
		lb := []byte{0}
		if _, err = io.ReadFull(conn, lb); err == nil {
			_, err = io.ReadFull(conn, make([]byte, int(lb[0])+2))
		}
	case 0x04:
		_, err = io.ReadFull(conn, make([]byte, 18))
	}
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}

func httpConnectDial(ctx context.Context, proxyAddr, target string, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: singbox-watchdog-probe/1\r\n\r\n", target, target); err != nil {
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodConnect})
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP CONNECT status %d", resp.StatusCode)
	}
	_ = conn.SetDeadline(time.Time{})
	ok = true
	return conn, nil
}

func adapterIP(name string) (net.IP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	needle := strings.ToLower(name)
	for _, ifc := range ifaces {
		if !strings.EqualFold(ifc.Name, name) && !strings.Contains(strings.ToLower(ifc.Name), needle) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			return nil, err
		}
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err != nil || ip == nil || ip.IsLoopback() {
				continue
			}
			if v4 := ip.To4(); v4 != nil {
				return v4, nil
			}
		}
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && ip != nil && !ip.IsLoopback() {
				return ip, nil
			}
		}
	}
	return nil, fmt.Errorf("adapter not found or has no unicast IP")
}

func statusLevel(status int) events.Severity {
	if status >= 100 && status < 500 {
		return events.SevInfo
	}
	return events.SevWarn
}

func finding(level events.Severity, field, client, message, suggestion string) events.ConfigFinding {
	return events.ConfigFinding{
		Level:      level,
		Field:      field,
		Client:     client,
		Message:    message,
		Suggestion: suggestion,
	}
}

func normalizeDomains(in []string) []string {
	out := make([]string, 0, len(in))
	for _, d := range in {
		d = strings.TrimSpace(strings.TrimPrefix(d, "*."))
		d = strings.Trim(d, ".")
		if d != "" {
			out = append(out, d)
		}
	}
	return uniqueStrings(out)
}

func uniqueStrings(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		key := strings.ToLower(s)
		if s == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, s)
	}
	return out
}
