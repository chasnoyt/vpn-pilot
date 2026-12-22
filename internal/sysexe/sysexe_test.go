package sysexe

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func withSystemRoot(t *testing.T, root string) {
	t.Helper()
	t.Setenv("SystemRoot", root)
	t.Setenv("windir", root)
	t.Setenv("WATCHDOG_PS_HOST", "")
	// Disable pwsh-7 discovery by default so the 5.1 / bare-name resolution is
	// what gets exercised; pwsh-preference has its own dedicated tests.
	stubPwsh7(t, "")
	ResetCacheForTest()
	t.Cleanup(ResetCacheForTest)
}

func stubPwsh7(t *testing.T, path string) {
	t.Helper()
	prev := pwsh7Path
	pwsh7Path = func() string { return path }
	t.Cleanup(func() { pwsh7Path = prev })
}

func TestPathResolvesKnownTools(t *testing.T) {
	root := t.TempDir()
	mkfile := func(parts ...string) {
		p := filepath.Join(append([]string{root}, parts...)...)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	mkfile("System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	mkfile("System32", "pnputil.exe")
	mkfile("System32", "taskkill.exe")
	withSystemRoot(t, root)

	if got := Path("powershell"); !strings.HasSuffix(got, filepath.Join("WindowsPowerShell", "v1.0", "powershell.exe")) {
		t.Errorf("powershell resolved to %q", got)
	}
	if got := Path("powershell.exe"); !strings.HasSuffix(got, "powershell.exe") || !filepath.IsAbs(got) {
		t.Errorf("powershell.exe resolved to %q", got)
	}
	if got := Path("pnputil"); got != filepath.Join(root, "System32", "pnputil.exe") {
		t.Errorf("pnputil resolved to %q", got)
	}
	if got := Path("taskkill.exe"); got != filepath.Join(root, "System32", "taskkill.exe") {
		t.Errorf("taskkill.exe resolved to %q", got)
	}
}

func TestPathFallsBackWhenMissing(t *testing.T) {
	withSystemRoot(t, t.TempDir()) // empty root — nothing resolvable

	if got := Path("netstat"); got != "netstat" {
		t.Errorf("missing tool must fall back to bare name, got %q", got)
	}
	if got := Path("powershell.exe"); got != "powershell.exe" {
		t.Errorf("missing powershell must fall back verbatim, got %q", got)
	}
}

func TestPathFallsBackWithoutSystemRoot(t *testing.T) {
	withSystemRoot(t, "")

	if got := Path("powershell"); got != "powershell" {
		t.Errorf("no SystemRoot must fall back, got %q", got)
	}
}

func TestPathPrefersPwsh7WhenAvailable(t *testing.T) {
	root := t.TempDir()
	ps51 := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if err := os.MkdirAll(filepath.Dir(ps51), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ps51, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	withSystemRoot(t, root) // stubs pwsh to "" and resets cache
	fakePwsh := filepath.Join(root, "pwsh", "pwsh.exe")
	stubPwsh7(t, fakePwsh)
	ResetCacheForTest()

	if got := Path("powershell"); got != fakePwsh {
		t.Errorf("powershell must prefer pwsh 7 when available, got %q want %q", got, fakePwsh)
	}
}

func TestParsePwshVersion(t *testing.T) {
	cases := []struct {
		in          string
		maj, mn, pt int
		preview     bool
	}{
		{"7.4.6", 7, 4, 6, false},
		{"7.5.0-preview.3", 7, 5, 0, true},
		{"7.10.1", 7, 10, 1, false},
		{"7.2", 7, 2, 0, false},
		{"", 0, 0, 0, false},
		{"garbage", 0, 0, 0, false},
	}
	for _, c := range cases {
		maj, mn, pt, pre := parsePwshVersion(c.in)
		if maj != c.maj || mn != c.mn || pt != c.pt || pre != c.preview {
			t.Errorf("parsePwshVersion(%q) = (%d,%d,%d,%v), want (%d,%d,%d,%v)",
				c.in, maj, mn, pt, pre, c.maj, c.mn, c.pt, c.preview)
		}
	}
}

func TestPickHighestPwsh(t *testing.T) {
	if got := pickHighestPwsh(nil); got != "" {
		t.Errorf("empty candidates must yield \"\", got %q", got)
	}
	cands := []pwshCandidate{
		{path: "p742", major: 7, minor: 4, patch: 2},
		{path: "p750pre", major: 7, minor: 5, patch: 0, preview: true},
		{path: "p746", major: 7, minor: 4, patch: 6},
		{path: "p710", major: 7, minor: 10, patch: 1},
	}
	if got := pickHighestPwsh(cands); got != "p710" {
		t.Errorf("highest patch/minor must win (numeric, not lexical): got %q want p710", got)
	}
	// Same version: stable beats preview regardless of order.
	tie := []pwshCandidate{
		{path: "pre", major: 7, minor: 4, patch: 6, preview: true},
		{path: "stable", major: 7, minor: 4, patch: 6},
	}
	if got := pickHighestPwsh(tie); got != "stable" {
		t.Errorf("stable must beat preview at equal version, got %q", got)
	}
}

func TestPathForcesWindowsPowerShellViaEnv(t *testing.T) {
	root := t.TempDir()
	ps51 := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	if err := os.MkdirAll(filepath.Dir(ps51), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ps51, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	withSystemRoot(t, root)
	stubPwsh7(t, filepath.Join(root, "pwsh", "pwsh.exe")) // pwsh present...
	t.Setenv("WATCHDOG_PS_HOST", "windows")               // ...but forced off
	ResetCacheForTest()

	if got := Path("powershell"); !strings.HasSuffix(got, filepath.Join("WindowsPowerShell", "v1.0", "powershell.exe")) {
		t.Errorf("WATCHDOG_PS_HOST=windows must force 5.1, got %q", got)
	}
}
