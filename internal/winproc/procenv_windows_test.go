//go:build windows

package winproc

import (
	"os"
	"os/exec"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestParseEnvBlock(t *testing.T) {
	// "A=1\0Bee=two words\0=C:=C:\\skip\0EMPTYVAL=\0\0trailing junk"
	block := utf16Block("A=1", "Bee=two words", "=C:=C:\\skip", "EMPTYVAL=")
	block = append(block, utf16Runes("trailing junk after double NUL")...)
	got := parseEnvBlock(block)

	want := map[string]string{"A": "1", "Bee": "two words", "EMPTYVAL": ""}
	if len(got) != len(want) {
		t.Fatalf("entry count = %d, want %d (%v)", len(got), len(want), got)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("key %q = %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got["=C:"]; ok {
		t.Errorf("drive-letter entry should be skipped, got %v", got)
	}
}

// TestProcessEnv_Self reads our own process env and checks a known var round-trips.
func TestProcessEnv_Self(t *testing.T) {
	marker := "VPN_PILOT_ENV_MARKER"
	want := "sentinel-42"
	os.Setenv(marker, want)
	defer os.Unsetenv(marker)

	env, err := ProcessEnv(uint32(os.Getpid()))
	if err != nil {
		t.Fatalf("ProcessEnv(self) error: %v", err)
	}
	if env[marker] != want {
		t.Fatalf("self env %q = %q, want %q", marker, env[marker], want)
	}
}

// TestProcessEnv_Child launches a child with a custom env var and reads it back
// out of the child's PEB.
func TestProcessEnv_Child(t *testing.T) {
	marker := "VPN_PILOT_CHILD_MARKER"
	want := "child-value-99"

	// `cmd /c pause` blocks on stdin, keeping the child alive while we read it.
	cmd := exec.Command("cmd.exe", "/c", "pause")
	cmd.Env = append(os.Environ(), marker+"="+want)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start child: %v", err)
	}
	defer func() {
		stdin.Close()
		cmd.Process.Kill()
		cmd.Wait()
	}()

	// Give the child a moment to initialise its PEB.
	deadline := time.Now().Add(3 * time.Second)
	var env map[string]string
	for time.Now().Before(deadline) {
		env, err = ProcessEnv(uint32(cmd.Process.Pid))
		if err == nil && env[marker] == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("child env %q = %q (err=%v), want %q", marker, env[marker], err, want)
}

// --- helpers -------------------------------------------------------------

// utf16Block encodes entries as NUL-separated UTF-16 and appends the final
// empty-string terminator (an extra NUL).
func utf16Block(entries ...string) []uint16 {
	var out []uint16
	for _, e := range entries {
		out = append(out, utf16Runes(e)...)
		out = append(out, 0)
	}
	out = append(out, 0) // double-NUL terminates the block
	return out
}

func utf16Runes(s string) []uint16 {
	u, _ := windows.UTF16FromString(s)
	// Drop the trailing NUL that UTF16FromString appends.
	if n := len(u); n > 0 && u[n-1] == 0 {
		u = u[:n-1]
	}
	return u
}
