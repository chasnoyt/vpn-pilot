//go:build e2e_singbox

// B265 against the real sing-box: a rule-set file changes while
// another program holds it open, sing-box keeps the old rules, and the repair
// loop makes it read the new ones.
//
//	$env:SINGBOX_BINARY = 'D:\path\to\sing-box.exe'
//	go test -tags=e2e_singbox -count=1 -run TestE2E_RuleSet ./internal/orchestrator/
package orchestrator

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/process"
	"singbox-watchdog/internal/sbgen"
)

func TestE2E_RuleSetReloadCollisionIsRepaired(t *testing.T) {
	bin := os.Getenv("SINGBOX_BINARY")
	if bin == "" {
		bin = filepath.Join("..", "..", "bin", "sing-box", "sing-box.exe")
	}
	if _, err := os.Stat(bin); err != nil {
		t.Skipf("no sing-box binary: %v", err)
	}
	o, _, _, _ := fallbackHarness(t, "direct", activator.StateUp)
	o.ruleSetReloadCh = make(chan string, 16)
	path := sbgen.DNSResolverRuleSetPath(o.cfg())
	blockAll := []byte(`{"version":1,"rules":[{"ip_cidr":["0.0.0.0/0"]}]}`)
	if err := os.WriteFile(path, blockAll, 0o600); err != nil {
		t.Fatal(err)
	}

	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	cfgBody, _ := json.Marshal(map[string]any{
		"log":       map[string]any{"level": "error"},
		"inbounds":  []any{map[string]any{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}},
		"outbounds": []any{map[string]any{"type": "direct", "tag": "direct"}, map[string]any{"type": "block", "tag": "block"}},
		"route": map[string]any{
			"rule_set": []any{map[string]any{"type": "local", "tag": sbgen.DNSResolverRuleSetTag, "format": "source", "path": path}},
			"rules":    []any{map[string]any{"rule_set": sbgen.DNSResolverRuleSetTag, "outbound": "block"}},
			"final":    "direct",
		},
	})
	cfgPath := filepath.Join(t.TempDir(), "sb.json")
	if err := os.WriteFile(cfgPath, cfgBody, 0o600); err != nil {
		t.Fatal(err)
	}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") }))
	defer target.Close()
	proxy, _ := url.Parse("http://" + l.Addr().String())
	passes := func() bool {
		c := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) { return proxy, nil }, DisableKeepAlives: true}}
		// Go never proxies loopback URLs through ProxyFromEnvironment, but an
		// explicit Proxy func is honoured.
		resp, err := c.Get(target.URL)
		if err != nil {
			return false
		}
		defer resp.Body.Close()
		return resp.StatusCode == http.StatusOK
	}

	failed := make(chan string, 16)
	runner := process.NewRunner(process.RunnerSpec{
		Name: "sing-box", Source: events.SrcSingBox, Path: bin, Args: []string{"run", "-c", cfgPath},
		StopSignal: process.StopKill, ShutdownTimeout: 3 * time.Second,
		OnRuleSetReloadFailure: func(tag string) { failed <- tag },
	}, events.NewBus(), zerolog.Nop())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = runner.Run(ctx) }()
	defer func() { cancel(); <-done; o.joinBackgroundWriters() }()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp4", l.Addr().String(), time.Second); err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("sing-box did not start: %v", runner.RecentErrorLines())
		}
	}
	if passes() {
		t.Fatal("the initial rule-set does not block — the test proves nothing")
	}

	// The new, open body lands while another program holds the file.
	if err := writeFailClosedRuleSet(path, sbgen.DynamicBypassRuleSetEmpty); err != nil {
		t.Fatal(err)
	}
	name, _ := windows.UTF16PtrFromString(filepath.FromSlash(path))
	h, err := windows.CreateFile(name, windows.GENERIC_READ, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatalf("lock the file: %v", err)
	}
	var tag string
	select {
	case tag = <-failed:
	case <-time.After(10 * time.Second):
		_ = windows.CloseHandle(h)
		t.Fatalf("sing-box reported no failed reload; errors: %v", runner.RecentErrorLines())
	}
	_ = windows.CloseHandle(h)
	time.Sleep(1500 * time.Millisecond)
	if passes() {
		t.Fatal("sing-box recovered by itself — the premise of the repair is wrong")
	}

	o.startRuleSetRepairLoop(ctx)
	o.noteRuleSetReloadFailure(tag)
	start := time.Now()
	for deadline := start.Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if passes() {
			t.Logf("new rules in effect %s after the signal", time.Since(start).Round(100*time.Millisecond))
			return
		}
	}
	t.Fatal("the new rules never took effect")
}
