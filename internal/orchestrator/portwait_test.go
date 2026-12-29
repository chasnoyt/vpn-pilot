package orchestrator

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/portconflict"
)

func TestSingBoxListenAddrsParsesInboundsAndClashAPI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "effective.json")
	body := `{
		"inbounds": [
			{"type": "tun", "tag": "tun-in"},
			{"type": "http", "tag": "http-bridge", "listen": "127.0.0.1", "listen_port": 18080},
			{"type": "mixed", "tag": "mixed-in", "listen_port": 2080}
		],
		"experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}}
	}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	got := singBoxListenAddrs(path)
	want := []string{"127.0.0.1:18080", "127.0.0.1:2080", "127.0.0.1:9090"}
	if len(got) != len(want) {
		t.Fatalf("addrs = %v, want %v", got, want)
	}
	seen := map[string]bool{}
	for _, a := range got {
		seen[a] = true
	}
	for _, w := range want {
		if !seen[w] {
			t.Fatalf("missing %q in %v", w, got)
		}
	}
}

func TestSingBoxListenAddrsBestEffort(t *testing.T) {
	if got := singBoxListenAddrs(""); got != nil {
		t.Fatalf("empty path: got %v, want nil", got)
	}
	if got := singBoxListenAddrs(filepath.Join(t.TempDir(), "missing.json")); got != nil {
		t.Fatalf("missing file: got %v, want nil", got)
	}
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := singBoxListenAddrs(bad); got != nil {
		t.Fatalf("bad json: got %v, want nil", got)
	}
}

func TestWaitForPortsFreeImmediateWhenFree(t *testing.T) {
	// Grab an ephemeral port and release it so the addr is known-free.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()

	start := time.Now()
	busy := waitForPortsFree(context.Background(), []string{addr}, portWaitTimeout)
	if len(busy) != 0 {
		t.Fatalf("busy = %v, want none", busy)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("free-port wait took %s, want immediate", elapsed)
	}
}

func TestWaitForPortsFreeTimesOutWhileHeld(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()

	busy := waitForPortsFree(context.Background(), []string{addr}, 1200*time.Millisecond)
	if len(busy) != 1 || busy[0] != addr {
		t.Fatalf("busy = %v, want [%s]", busy, addr)
	}
}

func TestWaitForPortsFreeRecoversWhenReleased(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	go func() {
		time.Sleep(700 * time.Millisecond)
		l.Close()
	}()

	busy := waitForPortsFree(context.Background(), []string{addr}, 5*time.Second)
	if len(busy) != 0 {
		t.Fatalf("busy = %v, want none after release", busy)
	}
}

func TestWaitForPortsFreeHonorsContextCancel(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	addr := l.Addr().String()

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(300 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	busy := waitForPortsFree(ctx, []string{addr}, 30*time.Second)
	if len(busy) != 1 {
		t.Fatalf("busy = %v, want the held addr", busy)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("cancel ignored: wait took %s", elapsed)
	}
}

func TestNewSingBoxPortConflictErrorEnrichesOwner(t *testing.T) {
	orig := lookupPortConflictForWait
	lookupPortConflictForWait = func(port int) (portconflict.Listener, error) {
		if port != 18080 {
			t.Fatalf("lookup port = %d, want 18080", port)
		}
		return portconflict.Listener{PID: 71384, ProcessName: "node"}, nil
	}
	t.Cleanup(func() { lookupPortConflictForWait = orig })

	err := newSingBoxPortConflictError([]string{"127.0.0.1:18080"})
	if got := err.category(); got != string(activator.FastFailBindConflict) {
		t.Fatalf("category = %q, want bind-conflict", got)
	}
	detail := err.detailMap()
	want := map[string]string{
		"host":    "127.0.0.1",
		"port":    "18080",
		"pid":     "71384",
		"process": "node",
	}
	for k, v := range want {
		if detail[k] != v {
			t.Fatalf("detail[%q] = %q, want %q (full detail: %#v)", k, detail[k], v, detail)
		}
	}
	if msg := err.Error(); !strings.Contains(msg, "node (PID 71384)") || !strings.Contains(msg, "free port 18080") {
		t.Fatalf("error = %q, want process + remediation", msg)
	}
}

func TestStartSingBoxHeldPortEmitsBindConflictConfigError(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, portText, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "sing-box.json")
	body := fmt.Sprintf(`{"inbounds":[{"type":"http","tag":"http-bridge","listen":"127.0.0.1","listen_port":%s}]}`, portText)
	if err := os.WriteFile(jsonPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	fakeExe := filepath.Join(dir, "sing-box.exe")
	if err := os.WriteFile(fakeExe, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}

	origLookup := lookupPortConflictForWait
	lookupPortConflictForWait = func(port int) (portconflict.Listener, error) {
		wantPort := mustAtoi(t, portText)
		if port != wantPort {
			t.Fatalf("lookup port = %d, want %d", port, wantPort)
		}
		return portconflict.Listener{PID: 71384, ProcessName: "node"}, nil
	}
	origTimeout := portWaitTimeout
	portWaitTimeout = 20 * time.Millisecond
	t.Cleanup(func() {
		lookupPortConflictForWait = origLookup
		portWaitTimeout = origTimeout
	})

	cfg := testConfig(nil)
	cfg.SingBox.Path = fakeExe
	cfg.SingBox.ConfigMode = config.SingBoxConfigModeManual
	cfg.SingBox.Config = jsonPath

	bus := events.NewBus()
	cmds := events.NewCommands()
	o := New(cfg, bus, cmds, zerolog.Nop())
	realActivator := newMockActivator("sing-box", nil, nil)
	o.singBoxActivatorFactory = func(path, profile string) activator.Activator {
		if path != jsonPath {
			t.Fatalf("json path = %q, want %q", path, jsonPath)
		}
		return realActivator
	}

	degraded := make(chan degradation, 1)
	sb, err := o.startSingBox(context.Background(), "p", degraded)
	if err != nil {
		t.Fatalf("startSingBox: %v", err)
	}
	defer sb.Stop(context.Background())
	if got := sb.Observe(); got != activator.StateConfigError {
		t.Fatalf("sing-box state = %s, want ConfigError", got)
	}
	if !realActivator.startAt.IsZero() {
		t.Fatal("real sing-box activator was started despite held listen port")
	}

	select {
	case ev := <-bus.Events:
		if ev.Kind != events.ConfigError {
			t.Fatalf("event kind = %s, want ConfigError", ev.Kind)
		}
		if ev.ConfigErrCategory != string(activator.FastFailBindConflict) {
			t.Fatalf("category = %q, want bind-conflict", ev.ConfigErrCategory)
		}
		if ev.ConfigErrDetail["port"] != portText || ev.ConfigErrDetail["process"] != "node" || ev.ConfigErrDetail["pid"] != "71384" {
			t.Fatalf("detail = %#v, want port/process/pid", ev.ConfigErrDetail)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for ConfigError event")
	}
}

func mustAtoi(t *testing.T, s string) int {
	t.Helper()
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		t.Fatalf("parse int %q: %v", s, err)
	}
	return n
}
