//go:build windows

package singleton

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/sysexe"
)

// nativeEnumerate walks the system process list via Toolhelp32Snapshot
// and returns the PIDs of processes whose image name matches namePrefix
// (with or without ".exe", case-insensitive). Native API; ~5 ms per
// call versus ~200 ms for a PowerShell shell-out.
func nativeEnumerate(ctx context.Context, namePrefix string) ([]int, error) {
	want := normalizeName(namePrefix) + ".exe"

	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer windows.CloseHandle(h)

	var entry windows.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	if err := windows.Process32First(h, &entry); err != nil {
		if errors.Is(err, syscall.Errno(windows.ERROR_NO_MORE_FILES)) {
			return nil, nil
		}
		return nil, fmt.Errorf("Process32First: %w", err)
	}

	var out []int
	for {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		name := strings.ToLower(strings.TrimRight(windows.UTF16ToString(entry.ExeFile[:]), "\x00"))
		if name == want {
			out = append(out, int(entry.ProcessID))
		}
		if err := windows.Process32Next(h, &entry); err != nil {
			if errors.Is(err, syscall.Errno(windows.ERROR_NO_MORE_FILES)) {
				break
			}
			return out, fmt.Errorf("Process32Next: %w", err)
		}
	}
	return out, nil
}

// nativeTaskkill shells out to taskkill.exe. We prefer it over a direct
// OpenProcess/TerminateProcess because taskkill handles the WM_CLOSE →
// CTRL_CLOSE_EVENT → TerminateProcess escalation correctly for console
// hosts (Bubble Tea TUI parents). Soft mode (no /F) gives the target a
// chance to run its Go signal handler and Bubble Tea teardown so
// terminal modes don't leak (focus reporting `[I`/`[O` per CLAUDE.md).
func nativeTaskkill(ctx context.Context, pid int, force bool) error {
	args := []string{"/PID", strconv.Itoa(pid)}
	if force {
		args = append(args, "/F")
	}
	cmd := exec.CommandContext(ctx, sysexe.Path("taskkill"), args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := boundedexec.CombinedOutput(ctx, cmd)
	if err != nil {
		return fmt.Errorf("taskkill %v: %s: %w", args, strings.TrimSpace(string(out)), err)
	}
	return nil
}
