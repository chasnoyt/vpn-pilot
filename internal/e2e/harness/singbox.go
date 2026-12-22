//go:build (e2e_route_policy || e2e_full) && windows

package harness

import (
	"bytes"
	"context"
	"os/exec"
	"sync"
	"testing"
	"time"
)

// SingBox owns one running sing-box.exe child for a single test. Cleanup is
// registered on t — even on panic the process is killed and stderr tailed
// into the failure output, so a stuck CI run does not leak the binary.
//
// Distinct from internal/process.Runner + internal/activator: production
// supervises sing-box with restart/freeze/window logic; the Layer-1 test
// just needs one-shot start + kill, with stderr captured for diagnostics.
type SingBox struct {
	Cmd    *exec.Cmd
	Stdout *bytes.Buffer
	Stderr *bytes.Buffer

	mu     sync.Mutex
	exited bool
}

// StartSingBox launches `sing-box.exe run -c <configPath>` and returns once
// the process is alive. Caller must wait separately (WaitForClashAPI,
// WaitForListen) before driving traffic — `Start` does not imply the
// inbounds finished binding.
//
// Stdout/Stderr are buffered in-memory (capped per-process by sing-box's own
// log_level and our log_level=warn fixture). On test failure the cleanup
// dumps the tail of each stream into t.Logf so the developer sees why
// sing-box rejected the config or refused to bind.
func StartSingBox(t *testing.T, binary, configPath string) *SingBox {
	t.Helper()
	sb := &SingBox{
		Stdout: &bytes.Buffer{},
		Stderr: &bytes.Buffer{},
	}
	sb.Cmd = exec.Command(binary, "run", "-c", configPath)
	sb.Cmd.Stdout = sb.Stdout
	sb.Cmd.Stderr = sb.Stderr
	if err := sb.Cmd.Start(); err != nil {
		t.Fatalf("start sing-box failed: %v\n  binary=%s\n  config=%s", err, binary, configPath)
	}
	t.Cleanup(func() {
		sb.mu.Lock()
		exited := sb.exited
		sb.mu.Unlock()
		if !exited && sb.Cmd.Process != nil {
			_ = sb.Cmd.Process.Kill()
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		done := make(chan struct{})
		go func() {
			_ = sb.Cmd.Wait()
			sb.mu.Lock()
			sb.exited = true
			sb.mu.Unlock()
			close(done)
		}()
		select {
		case <-done:
		case <-ctx.Done():
			t.Logf("sing-box did not exit within 3s after Kill")
		}
		if t.Failed() {
			t.Logf("sing-box stderr (tail):\n%s", tailLog(sb.Stderr.String(), 4000))
			t.Logf("sing-box stdout (tail):\n%s", tailLog(sb.Stdout.String(), 4000))
			t.Logf("sing-box invocation: %s run -c %s", binary, configPath)
		}
	})
	return sb
}

// PID returns the running sing-box pid, or 0 if none.
func (sb *SingBox) PID() int {
	if sb == nil || sb.Cmd == nil || sb.Cmd.Process == nil {
		return 0
	}
	return sb.Cmd.Process.Pid
}

// tailLog returns up to the last `max` bytes of s, prefixed with "..." when
// truncated. Used purely for diagnostic dumps on test failure.
func tailLog(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return "..." + s[len(s)-max:]
}
