// diag-tool — pre-flight diagnostics for a target host:port or URL.
//
// Wraps internal/probe.TraceURL (the same code the TUI [t] Trace-URL
// feature runs) and adds layers it doesn't cover:
//
//   - L4-UDP probe: many internal DNS servers listen only on UDP:53.
//     A TCP-only probe gives false-negatives (the B16 incident.)
//   - TLS detail: SNI sent, protocol version, cipher, cert CN, validity.
//     "TLS handshake OK" alone does not tell you whether you reached
//     the right server — the cert subject does.
//   - Egress IP: which public IP you appear as for the connection.
//     Important when a server geo-filters or IP-allowlists.
//   - AnyConnect-protocol probe: for Cisco endpoints, the server
//     accepts TLS but does not respond to a plain GET — only POST to
//     /CSCOSSLC/config-auth with the right headers. Generic HTTP probe
//     reports "timeout" for a healthy AnyConnect server.
//
// Use this BEFORE telling the user "should work now": on 2026-05-27 an
// hour went into a corp target that TCP-port checks alone called healthy.
//
// Usage:
//
//	bin/diag-tool.exe -url https://intranet.corp.example/
//	bin/diag-tool.exe -url vpn.corp.example:443 -kind anyconnect
//	bin/diag-tool.exe -url 10.0.0.53:53 -kind dns
//
// Flags:
//
//	-config <path>     Path to config.yaml (default ./config.yaml). Used
//	                   for the routing-policy step (which outbound).
//	-profile <name>    Active profile (default cfg.DefaultProfile).
//	-url <target>      URL or host:port to diagnose. Required.
//	-kind <auto|dns|http|anyconnect>
//	                   Probe specialisation:
//	                     auto       — guess from URL scheme/port (default)
//	                     dns        — UDP DNS probe only
//	                     http       — TCP + TLS + HTTP GET
//	                     anyconnect — TCP + TLS + AnyConnect POST
//	-egress            Also probe egress IP (curl https://api.ipify.org).
//	                   Off by default to keep runs fast.
//	-format <text|json>
//	                   Output format. text = human-readable; json =
//	                   stable for parsing into another tool.
//
// Exit codes: 0 all layers OK, 1 at least one layer failed, 2 IO/config error.
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/probe"
)

type stepResult struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warn | error | skipped
	Detail string `json:"detail"`
	Error  string `json:"error,omitempty"`
}

type diagResult struct {
	Target string       `json:"target"`
	Kind   string       `json:"kind"`
	Trace  []stepResult `json:"trace_url_steps,omitempty"`
	Extra  []stepResult `json:"extra_steps"`
}

func main() {
	cfgPath := flag.String("config", "./config.yaml", "path to config.yaml")
	profile := flag.String("profile", "", "profile (default: cfg.DefaultProfile)")
	target := flag.String("url", "", "URL or host:port to diagnose (required)")
	kindFlag := flag.String("kind", "auto", "auto | dns | http | anyconnect")
	egress := flag.Bool("egress", false, "also probe egress IP")
	format := flag.String("format", "text", "text | json")
	flag.Parse()

	if strings.TrimSpace(*target) == "" {
		fmt.Fprintln(os.Stderr, "[error] -url is required")
		flag.Usage()
		os.Exit(2)
	}

	absCfg, err := filepath.Abs(*cfgPath)
	if err != nil {
		exitErr(2, fmt.Errorf("resolve config: %w", err))
	}
	cfg, warnings, err := config.Load(absCfg)
	if err != nil {
		exitErr(2, fmt.Errorf("load config: %w", err))
	}
	for _, w := range warnings {
		fmt.Fprintf(os.Stderr, "[warn] %s\n", w)
	}
	activeProfile := *profile
	if activeProfile == "" {
		activeProfile = cfg.DefaultProfile
	}

	kind := strings.ToLower(strings.TrimSpace(*kindFlag))
	if kind == "auto" {
		kind = detectKind(*target)
	}

	res := diagResult{Target: *target, Kind: kind}

	// Layer 1-4: reuse existing TraceURL.
	if kind != "dns" {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		tr := probe.TraceURL(ctx, cfg, activeProfile, *target)
		cancel()
		for _, s := range tr.Steps {
			res.Trace = append(res.Trace, stepResult{
				Name: s.Name, Status: string(s.Status), Detail: s.Detail, Error: s.Error,
			})
		}
	}

	// Extra layer: protocol-specific probes the generic TraceURL doesn't do.
	switch kind {
	case "dns":
		host, port := splitHostPort(*target, "53")
		res.Extra = append(res.Extra, udpDNSProbe(host, port))
	case "anyconnect":
		host, port := splitHostPort(*target, "443")
		res.Extra = append(res.Extra, tlsDetailProbe(host, port, hostnameOnly(*target)))
		res.Extra = append(res.Extra, anyConnectProbe(host, port))
	case "http":
		host, port := splitHostPort(*target, "443")
		res.Extra = append(res.Extra, tlsDetailProbe(host, port, hostnameOnly(*target)))
		// HTTPS GET is already covered by TraceURL — skip duplicate.
	}

	if *egress {
		res.Extra = append(res.Extra, egressProbe())
	}

	switch *format {
	case "json":
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(res)
	default:
		printText(res)
	}

	if hasError(res) {
		os.Exit(1)
	}
}

// detectKind heuristically picks the probe specialisation from the
// URL/target shape. DNS ports get the DNS probe, an AnyConnect protocol
// path gets the AnyConnect probe, everything else is generic HTTP.
func detectKind(target string) string {
	t := strings.ToLower(target)
	if strings.Contains(t, ":53") || strings.HasSuffix(t, ":53") {
		return "dns"
	}
	// Only the protocol path identifies AnyConnect; a bare headend name
	// says nothing, so for one pass -kind anyconnect explicitly.
	if strings.Contains(t, "/cscosslc/") {
		return "anyconnect"
	}
	return "http"
}

func hostnameOnly(target string) string {
	t := strings.TrimSpace(target)
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil {
			return u.Hostname()
		}
	}
	if i := strings.Index(t, ":"); i > 0 {
		return t[:i]
	}
	return t
}

func splitHostPort(target, defaultPort string) (string, string) {
	t := strings.TrimSpace(target)
	if strings.Contains(t, "://") {
		if u, err := url.Parse(t); err == nil {
			host := u.Hostname()
			port := u.Port()
			if port == "" {
				if u.Scheme == "http" {
					port = "80"
				} else {
					port = defaultPort
				}
			}
			return host, port
		}
	}
	if h, p, err := net.SplitHostPort(t); err == nil {
		return h, p
	}
	return t, defaultPort
}

// udpDNSProbe sends a minimal RFC 1035 DNS query (root QNAME, type A,
// class IN) over UDP and waits up to 1.5s for any reply byte. The B16
// lesson: TCP:53 probe is wrong for DNS servers — they almost always
// only listen on UDP. This step replaces the false-positive zombie
// detection from the alert-only tunnel-health package.
func udpDNSProbe(host, port string) stepResult {
	step := stepResult{Name: "udp-dns"}
	p, err := strconv.Atoi(port)
	if err != nil {
		step.Status = string(events.TraceStepError)
		step.Error = "bad port: " + port
		return step
	}
	conn, err := net.DialTimeout("udp", net.JoinHostPort(host, strconv.Itoa(p)), 1500*time.Millisecond)
	if err != nil {
		step.Status = string(events.TraceStepError)
		step.Error = err.Error()
		return step
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(1500 * time.Millisecond))
	// Minimal valid DNS query: id 0x1234, RD=1, QDCOUNT=1, root QNAME,
	// QTYPE=A, QCLASS=IN.
	q := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0x00, 0x00, 0x01, 0x00, 0x01}
	t0 := time.Now()
	if _, err := conn.Write(q); err != nil {
		step.Status = string(events.TraceStepError)
		step.Error = "send: " + err.Error()
		return step
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	dt := time.Since(t0)
	if err != nil {
		step.Status = string(events.TraceStepError)
		step.Error = "no reply: " + err.Error()
		return step
	}
	step.Status = string(events.TraceStepOK)
	step.Detail = fmt.Sprintf("UDP %s:%s replied %dB in %dms", host, port, n, dt.Milliseconds())
	return step
}

// tlsDetailProbe completes a TLS handshake to host:port with SNI set
// to sni, then reports the cert subject, protocol, cipher, validity.
// Helps spot mid-handshake server-side rejection (cert mismatch, MITM)
// distinct from L4 reachability.
func tlsDetailProbe(host, port, sni string) stepResult {
	step := stepResult{Name: "tls-detail"}
	addr := net.JoinHostPort(host, port)
	d := net.Dialer{Timeout: 5 * time.Second}
	t0 := time.Now()
	rawConn, err := d.Dial("tcp", addr)
	if err != nil {
		step.Status = string(events.TraceStepError)
		step.Error = "tcp: " + err.Error()
		return step
	}
	defer rawConn.Close()
	conf := &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
	}
	tc := tls.Client(rawConn, conf)
	_ = tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := tc.Handshake(); err != nil {
		step.Status = string(events.TraceStepError)
		step.Error = "handshake: " + err.Error()
		return step
	}
	cs := tc.ConnectionState()
	cert := ""
	notAfter := ""
	if len(cs.PeerCertificates) > 0 {
		c := cs.PeerCertificates[0]
		cert = c.Subject.CommonName
		notAfter = c.NotAfter.Format("2006-01-02")
	}
	step.Status = string(events.TraceStepOK)
	step.Detail = fmt.Sprintf("SNI=%s TLSver=%s cipher=0x%x cert.CN=%s exp=%s in %dms",
		sni, tlsVersionName(cs.Version), cs.CipherSuite, cert, notAfter, time.Since(t0).Milliseconds())
	_ = tc.Close()
	return step
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "1.0"
	case tls.VersionTLS11:
		return "1.1"
	case tls.VersionTLS12:
		return "1.2"
	case tls.VersionTLS13:
		return "1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

// anyConnectProbe POSTs the AnyConnect <config-auth> init payload to
// /CSCOSSLC/config-auth?client=vpn with the User-Agent / X-Aggregate-Auth
// headers a real client sends. A healthy server returns 200 with a
// <config-auth> XML response or a 401 challenge — both are signals the
// server is alive at the AnyConnect protocol level. A generic GET of /
// reports "timeout" for a healthy AnyConnect server (the B16-class
// false-positive that wasted an hour on 2026-05-27).
func anyConnectProbe(host, port string) stepResult {
	step := stepResult{Name: "anyconnect"}
	body := strings.NewReader(`<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="init">
<version who="vpn">5.1.9.113</version>
<device-id>win</device-id>
</config-auth>`)
	endpoint := fmt.Sprintf("https://%s/CSCOSSLC/config-auth?client=vpn", net.JoinHostPort(host, port))
	req, _ := http.NewRequest("POST", endpoint, body)
	req.Header.Set("User-Agent", "AnyConnect Windows 5.1.9.113")
	req.Header.Set("X-Aggregate-Auth", "1")
	req.Header.Set("X-Transcend-Version", "1")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := &http.Client{
		Timeout: 8 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			Proxy:           nil, // bypass any system proxy — direct probe
		},
	}
	t0 := time.Now()
	resp, err := client.Do(req)
	dt := time.Since(t0)
	if err != nil {
		step.Status = string(events.TraceStepError)
		step.Error = err.Error()
		return step
	}
	defer resp.Body.Close()
	step.Status = string(events.TraceStepOK)
	step.Detail = fmt.Sprintf("HTTP %d in %dms (server alive at AnyConnect protocol level)", resp.StatusCode, dt.Milliseconds())
	if resp.StatusCode >= 500 {
		step.Status = string(events.TraceStepWarn)
	}
	return step
}

// egressProbe asks https://api.ipify.org what public IP we appear as.
// Helps detect "egress went through Karing-VPS" vs "direct via Wi-Fi"
// situations — important when a target geo-filters by source IP.
func egressProbe() stepResult {
	step := stepResult{Name: "egress"}
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get("https://api.ipify.org")
	if err != nil {
		step.Status = string(events.TraceStepError)
		step.Error = err.Error()
		return step
	}
	defer resp.Body.Close()
	buf := make([]byte, 64)
	n, _ := resp.Body.Read(buf)
	step.Status = string(events.TraceStepOK)
	step.Detail = "egress IP: " + strings.TrimSpace(string(buf[:n]))
	return step
}

func hasError(res diagResult) bool {
	for _, s := range res.Trace {
		if s.Status == string(events.TraceStepError) {
			return true
		}
	}
	for _, s := range res.Extra {
		if s.Status == string(events.TraceStepError) {
			return true
		}
	}
	return false
}

func printText(res diagResult) {
	fmt.Printf("Target: %s  (kind=%s)\n", res.Target, res.Kind)
	if len(res.Trace) > 0 {
		fmt.Println("--- TraceURL steps (routing policy + L4 + DNS) ---")
		for _, s := range res.Trace {
			fmt.Printf("  [%-7s] %-10s  %s%s\n",
				s.Status, s.Name, s.Detail, errSuffix(s.Error))
		}
	}
	if len(res.Extra) > 0 {
		fmt.Println("--- Extra protocol-specific steps ---")
		for _, s := range res.Extra {
			fmt.Printf("  [%-7s] %-10s  %s%s\n",
				s.Status, s.Name, s.Detail, errSuffix(s.Error))
		}
	}
}

func errSuffix(s string) string {
	if s == "" {
		return ""
	}
	return "  // " + s
}

func exitErr(code int, err error) {
	fmt.Fprintf(os.Stderr, "[error] %v\n", err)
	os.Exit(code)
}
