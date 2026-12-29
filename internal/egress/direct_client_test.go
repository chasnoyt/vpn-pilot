package egress

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// A user-level HTTP(S)_PROXY must not answer for this host. It once did: the
// lookups followed the environment, so the "public address" was the proxy's exit
// and an IPv6-capable proxy read as an IPv6 leak. net/http reads the proxy
// variables once per process, hence the child.
func TestLookupIgnoresTheProxyEnvironment(t *testing.T) {
	const childEnv = "EGRESS_PROXY_TEST_CHILD"
	if os.Getenv(childEnv) == "" {
		proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte("2001:db8::bad"))
		}))
		defer proxy.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLookupIgnoresTheProxyEnvironment$", "-test.v")
		cmd.Env = append(os.Environ(), childEnv+"=1",
			"HTTP_PROXY="+proxy.URL, "HTTPS_PROXY="+proxy.URL, "NO_PROXY=")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("with a proxy in the environment: %v\n%s", err, out)
		}
		return
	}
	l := NewLookuper(2 * time.Second)
	l.PrimaryURL = "http://egress-test.invalid/json"
	l.V6URL = "http://egress-test.invalid/"
	info := l.Lookup(context.Background())
	if info.IP6 != "" {
		t.Errorf("the proxy's answer was taken for this host's IPv6 address: %q", info.IP6)
	}
	if info.Err == "" || strings.Contains(info.Err, "parse") {
		t.Errorf("Err = %q, want a failure to reach the unresolvable host itself", info.Err)
	}
}

// Only an IPv6 address proves IPv6 connectivity: a dual-stack echo service
// answers an IPv4 request with an IPv4 address, a captive portal with a page.
func TestLookupV6AcceptsOnlyAnIPv6Address(t *testing.T) {
	for body, want := range map[string]string{
		"2001:db8::1\n":      "2001:db8::1",
		"203.0.113.45":       "",
		"::ffff:203.0.113.1": "",
		"<html></html>":      "",
		"":                   "",
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		l := NewLookuper(2 * time.Second)
		l.V6URL = srv.URL
		l.V6Client = l.HTTPClient // httptest listens on 127.0.0.1
		got, err := l.fetchV6(context.Background())
		srv.Close()
		if got != want || (err == nil) != (want != "") {
			t.Errorf("answer %q: got %q, err %v; want %q", body, got, err, want)
		}
	}
}
