//go:build windows

package process

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

// PROC_THREAD_ATTRIBUTE_JOB_LIST is missing from x/sys/windows.
const procThreadAttributeJobList = 0x0002000d

// The owner-death regression test pauses the owner at this syscall boundary.
var createRunnerProcess = windows.CreateProcess

type processTree struct {
	job windows.Handle
}

func startProcess(cmd *exec.Cmd, files []*os.File) (*os.Process, *processTree, error) {
	path, err := resolveRunnerExecutable(cmd.Path, cmd.Dir)
	if err != nil {
		return nil, nil, err
	}
	exe, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, nil, err
	}
	args, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(cmd.Args))
	if err != nil {
		return nil, nil, err
	}
	var dir *uint16
	if cmd.Dir != "" {
		dir, err = windows.UTF16PtrFromString(cmd.Dir)
		if err != nil {
			return nil, nil, err
		}
	}

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("create job: %w", err)
	}
	tree := &processTree{job: job}
	proc, err := startInJob(exe, args, dir, cmd.Environ(), files, job)
	if err != nil {
		tree.close()
		return nil, nil, err
	}
	return proc, tree, nil
}

// CreateProcess resolves a relative application name in the parent's working
// directory. Resolve it against the child's directory as os/exec does.
func resolveRunnerExecutable(path, dir string) (string, error) {
	if dir != "" && !filepath.IsAbs(path) {
		base, err := filepath.Abs(dir)
		if err != nil {
			return "", err
		}
		volume := filepath.VolumeName(path)
		switch {
		case volume == "" && os.IsPathSeparator(path[0]):
			path = filepath.VolumeName(base) + path
		case volume == "":
			path = filepath.Join(base, path)
		case strings.EqualFold(volume, filepath.VolumeName(base)):
			path = filepath.Join(base, path[len(volume):])
		}
	}
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return exec.LookPath(path)
}

func startInJob(exe, args, dir *uint16, env []string, files []*os.File, job windows.Handle) (*os.Process, error) {
	var info windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	info.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&info)), uint32(unsafe.Sizeof(info))); err != nil {
		return nil, fmt.Errorf("set job limits: %w", err)
	}

	attributes, err := windows.NewProcThreadAttributeList(2)
	if err != nil {
		return nil, err
	}
	defer attributes.Delete()

	// Assignment is part of CreateProcess. A separate AssignProcessToJobObject
	// leaves a runnable child outside the job if its owner dies in between.
	if err := attributes.Update(procThreadAttributeJobList, unsafe.Pointer(&job), unsafe.Sizeof(job)); err != nil {
		return nil, fmt.Errorf("set job list: %w", err)
	}

	var handles [3]windows.Handle
	self := windows.CurrentProcess()
	for i, f := range files {
		if err := windows.DuplicateHandle(self, windows.Handle(f.Fd()), self, &handles[i], 0, true, windows.DUPLICATE_SAME_ACCESS); err != nil {
			return nil, err
		}
		defer windows.CloseHandle(handles[i])
	}
	if err := attributes.Update(windows.PROC_THREAD_ATTRIBUTE_HANDLE_LIST, unsafe.Pointer(&handles[0]), unsafe.Sizeof(handles)); err != nil {
		return nil, err
	}

	var startup windows.StartupInfoEx
	startup.Cb = uint32(unsafe.Sizeof(startup))
	startup.Flags = windows.STARTF_USESTDHANDLES
	startup.StdInput, startup.StdOutput, startup.StdErr = handles[0], handles[1], handles[2]
	startup.ProcThreadAttributeList = attributes.List()
	var pi windows.ProcessInformation
	flags := uint32(windows.CREATE_NEW_PROCESS_GROUP | windows.CREATE_UNICODE_ENVIRONMENT | windows.EXTENDED_STARTUPINFO_PRESENT)
	block := windowsEnvironmentBlock(env)
	if err := createRunnerProcess(exe, args, nil, nil, true, flags, &block[0], dir, &startup.StartupInfo, &pi); err != nil {
		return nil, err
	}
	defer windows.CloseHandle(pi.Thread)
	defer windows.CloseHandle(pi.Process)
	// Keep the creation handle open until Go owns a handle to the same PID.
	return os.FindProcess(int(pi.ProcessId))
}

func windowsEnvironmentBlock(env []string) []uint16 {
	var block []uint16
	for _, entry := range env {
		for _, r := range entry {
			block = utf16.AppendRune(block, r)
		}
		block = append(block, 0)
	}
	if len(block) == 0 {
		block = append(block, 0)
	}
	return append(block, 0)
}

func (t *processTree) kill(_ *os.Process) error {
	return windows.TerminateJobObject(t.job, 1)
}

func (t *processTree) close() {
	if t != nil && t.job != 0 {
		_ = windows.CloseHandle(t.job)
		t.job = 0
	}
}

// sendCtrlBreak delivers CTRL_BREAK_EVENT to the child's process group.
// sing-box's Windows signal handler catches this and triggers its own cleanup
// (notably TUN teardown) — much better than Process.Kill.
func sendCtrlBreak(pid int) error {
	return windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(pid))
}
