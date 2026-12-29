//go:build windows

package killswitch

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"singbox-watchdog/internal/boundedexec"
)

const (
	netshTimeout = 20 * time.Second
	rulesKey     = `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`
)

// runNetsh runs netsh.exe with an explicit command line: a value with spaces
// goes as key="value", the form netsh documents (Go's default quoting would
// wrap the whole "key=value" token).
func runNetsh(ctx context.Context, args []string) (int, string, error) {
	exe := filepath.Join(os.Getenv("SystemRoot"), "System32", "netsh.exe")
	if os.Getenv("SystemRoot") == "" {
		exe = "netsh.exe"
	}
	ctx, cancel := context.WithTimeout(ctx, netshTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: windows.CREATE_NO_WINDOW,
		CmdLine:       netshCmdLine(exe, args),
	}
	out, err := boundedexec.CombinedOutput(ctx, cmd)
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), string(out), nil
	}
	if err != nil {
		return -1, string(out), err
	}
	return 0, string(out), nil
}

func netshCmdLine(exe string, args []string) string {
	parts := []string{`"` + exe + `"`}
	for _, a := range args {
		if k, v, ok := strings.Cut(a, "="); ok && strings.ContainsAny(v, " \t") {
			a = k + `="` + v + `"`
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}

// listInstalled reads the local policy store directly: locale-independent
// (netsh output is translated) and readable without elevation.
func listInstalled() ([]Installed, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, rulesKey, registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadValueNames(-1)
	if err != nil {
		return nil, err
	}
	var out []Installed
	for _, n := range names {
		data, _, err := k.GetStringValue(n)
		if err != nil || !strings.Contains(data, "Name="+RuleName) {
			continue
		}
		if r, ok := parseRule(data); ok {
			out = append(out, r)
		}
	}
	return out, nil
}
