//go:build !windows

package process

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

type processTree struct{}

func startProcess(cmd *exec.Cmd, files []*os.File) (*os.Process, *processTree, error) {
	proc, err := os.StartProcess(cmd.Path, cmd.Args, &os.ProcAttr{
		Dir:   cmd.Dir,
		Env:   cmd.Environ(),
		Files: files,
		Sys:   &syscall.SysProcAttr{Setpgid: true},
	})
	return proc, &processTree{}, err
}

func (t *processTree) kill(proc *os.Process) error {
	pgid, err := syscall.Getpgid(proc.Pid)
	if err != nil {
		return proc.Kill()
	}
	if err := syscall.Kill(-pgid, syscall.SIGKILL); err != nil {
		return proc.Kill()
	}
	return nil
}

func (t *processTree) close() {}

func sendCtrlBreak(pid int) error {
	return fmt.Errorf("ctrl-break not supported on this platform")
}
