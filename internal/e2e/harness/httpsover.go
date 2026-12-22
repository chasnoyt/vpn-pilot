//go:build e2e_full && windows

package harness

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// FetchHTTPS performs a TLS handshake over the supplied conn (assumed to
// be a SOCKS5-tunneled net.Conn ready for raw bytes), sends a single
// HTTP/1.1 GET, reads the response, and returns the status code + body.
// Used by the Layer-2 egress-IP case to make api.ipify.org reachable
// through sing-box's outbound chain without involving the OS resolver or
// the Go default Transport.
//
// Distinct from internal/probe.httpsProbe which uses http.Client with a
// custom Dialer — that path opens its own conn, while the Layer-2 test
// already has a conn returned from harness.DialThroughSOCKS and must
// reuse it so the bytes flow through the chain we just routed.
func FetchHTTPS(conn net.Conn, rawURL string, timeout time.Duration) (statusCode int, body string, err error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return 0, "", fmt.Errorf("parse url: %w", err)
	}
	if u.Scheme != "https" {
		return 0, "", fmt.Errorf("FetchHTTPS only handles https://, got %q", u.Scheme)
	}
	host := u.Hostname()
	if host == "" {
		return 0, "", fmt.Errorf("url missing host: %q", rawURL)
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		return 0, "", err
	}
	tlsConn := tls.Client(conn, &tls.Config{ServerName: host})
	if err := tlsConn.Handshake(); err != nil {
		return 0, "", fmt.Errorf("tls handshake: %w", err)
	}
	req, err := http.NewRequest(http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", "vpn-pilot-e2e/1.0")
	req.Header.Set("Connection", "close")
	if err := req.Write(tlsConn); err != nil {
		return 0, "", fmt.Errorf("write request: %w", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tlsConn), req)
	if err != nil {
		return 0, "", fmt.Errorf("read response: %w", err)
	}
	defer resp.Body.Close()
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return resp.StatusCode, "", fmt.Errorf("read body: %w", err)
	}
	return resp.StatusCode, strings.TrimSpace(string(bodyBytes)), nil
}
