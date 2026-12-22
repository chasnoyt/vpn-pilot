//go:build windows && e2e_proxyhealth

package proxyhealth

import (
	"os"
	"strconv"
	"testing"
)

// TestNativeSampleE2E exercises the real GetProcessHandleCount + Toolhelp32
// thread-count path against a live process, so the syscall wiring (which the
// seam-based unit tests cannot cover) is validated against ground truth.
//
//	go test -tags=e2e_proxyhealth -run TestNativeSampleE2E -v ./internal/proxyhealth/
//
// with PROXYHEALTH_PID=<pid> (e.g. the Karing core / owner of :3067). Compare
// the logged threads/handles against Get-Process <pid> | Select Handles,@{Threads}.
func TestNativeSampleE2E(t *testing.T) {
	raw := os.Getenv("PROXYHEALTH_PID")
	if raw == "" {
		t.Skip("set PROXYHEALTH_PID to a live PID")
	}
	pid, err := strconv.Atoi(raw)
	if err != nil || pid <= 0 {
		t.Fatalf("bad PROXYHEALTH_PID %q", raw)
	}
	s, ok := nativeSample(uint32(pid))
	if !ok {
		t.Fatalf("nativeSample(%d) returned ok=false (process gone?)", pid)
	}
	t.Logf("pid=%d threads=%d handles=%d", s.PID, s.Threads, s.Handles)
	if s.Threads == 0 {
		t.Errorf("threads=0, expected >0 for a live process")
	}

	// Cross-check port resolution too when PROXYHEALTH_PORT is provided.
	if p := os.Getenv("PROXYHEALTH_PORT"); p != "" {
		port, _ := strconv.Atoi(p)
		got, ok := nativeResolvePort(port)
		t.Logf("nativeResolvePort(%d) = %d ok=%v", port, got, ok)
		if ok && got != uint32(pid) {
			t.Errorf("port %d resolved to pid %d, want %d", port, got, pid)
		}
	}
}
