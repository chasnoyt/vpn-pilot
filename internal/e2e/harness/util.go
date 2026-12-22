//go:build (e2e_route_policy || e2e_full) && windows

// Package harness provides building blocks for Layer-1 vpn-pilot E2E tests.
// All public symbols are guarded by the e2e_route_policy build tag so a
// regular `go vet` / `go test` never sees them. See ../README.md for the
// design rationale and how to run the tests.
package harness

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/probe"
)

// ResolveSingBoxBinary picks a sing-box.exe path with the same priority order
// the sbgen E2E test uses, so a developer can run any *_e2e_* suite with a
// single SINGBOX_BINARY env var:
//
//  1. SINGBOX_BINARY env var (explicit override).
//  2. ../../sing-box/sing-box.exe — the bundled location populated by
//     scripts/fetch-singbox.ps1 when the test runs from internal/e2e/.
//
// On miss the test is skipped, not failed, so a CI agent without the binary
// fetched yet sees a clear cause-of-skip rather than a phantom failure.
func ResolveSingBoxBinary(t *testing.T) string {
	t.Helper()
	candidates := []string{}
	if env := strings.TrimSpace(os.Getenv("SINGBOX_BINARY")); env != "" {
		candidates = append(candidates, env)
	}
	candidates = append(candidates, filepath.Join("..", "..", "sing-box", "sing-box.exe"))
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			abs, err := filepath.Abs(c)
			if err == nil {
				return abs
			}
			return c
		}
	}
	t.Skipf("sing-box binary not found (set SINGBOX_BINARY or run scripts/fetch-singbox.ps1); checked: %v", candidates)
	return ""
}

// MustFreePort returns a localhost TCP port that was free at the moment of
// the call. The kernel may reassign it before the caller binds, so collisions
// are theoretically possible — but for a 5-port test on a developer machine
// the race window is acceptable. Run-time bind failures are surfaced clearly.
func MustFreePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("MustFreePort listen: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatalf("MustFreePort close: %v", err)
	}
	return port
}

// WaitForListen polls addr until a TCP connect succeeds or the timeout
// elapses. Returns nil on first success or the last connect error on
// timeout. Used to wait for sing-box's SOCKS inbound to bind, which the
// clash-api /version poll alone does not guarantee (clash-api can come up
// before any inbound finishes binding).
func WaitForListen(addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return nil
		}
		lastErr = err
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("nothing listening at %s after %s", addr, timeout)
	}
	return fmt.Errorf("WaitForListen %s: %w", addr, lastErr)
}

// WaitForClashAPI polls /version through the supplied client until it returns
// a non-empty version or the timeout elapses. Reuses probe.ClashClient so the
// test exercises the same HTTP path the real watchdog uses to read sing-box
// state — a regression in the clash_api wiring fails this gate, not just
// downstream attribution.
func WaitForClashAPI(ctx context.Context, client *probe.ClashClient, timeout time.Duration) error {
	if client == nil {
		return fmt.Errorf("WaitForClashAPI: nil client (cfg.ClashAPI disabled?)")
	}
	deadline := time.Now().Add(timeout)
	var lastErr string
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		snap := client.Snapshot(ctx)
		if snap.Version != "" {
			return nil
		}
		lastErr = snap.Err
		time.Sleep(100 * time.Millisecond)
	}
	if lastErr == "" {
		lastErr = "no version response"
	}
	return fmt.Errorf("WaitForClashAPI %s: %s", client.BaseURL, lastErr)
}
