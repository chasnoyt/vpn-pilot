//go:build windows

package main

import (
	"bytes"
	"os/exec"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const smokeTimeout = 15 * time.Second

type smokeWatchdog struct {
	cmd    *exec.Cmd
	job    windows.Handle
	done   chan struct{}
	output bytes.Buffer
	err    error
}

func startSmokeWatchdog(t *testing.T, dir string, args ...string) *smokeWatchdog {
	t.Helper()
	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatalf("create smoke job: %v", err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(job) })

	var limits windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	if _, err := windows.SetInformationJobObject(job, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		t.Fatalf("set smoke job limits: %v", err)
	}

	cmd := exec.Command(smokeExe, append([]string{smokeWatchdogArg}, args...)...)
	cmd.Dir = dir
	cmd.WaitDelay = 2 * time.Second
	child := &smokeWatchdog{cmd: cmd, job: job, done: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = &child.output, &child.output
	gate, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("create smoke startup pipe: %v", err)
	}
	defer gate.Close()
	if err := cmd.Start(); err != nil {
		t.Fatalf("start smoke watchdog: %v", err)
	}
	go func() {
		child.err = cmd.Wait()
		close(child.done)
	}()
	t.Cleanup(func() {
		if err := windows.TerminateJobObject(job, 1); err != nil {
			t.Errorf("terminate smoke job: %v", err)
		}
		child.wait(t)
		child.requireEmptyJob(t)
	})

	proc, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid))
	if err != nil {
		t.Fatalf("open smoke watchdog for job assignment: %v", err)
	}
	defer windows.CloseHandle(proc)
	if err := windows.AssignProcessToJobObject(job, proc); err != nil {
		t.Fatalf("assign smoke watchdog to job: %v", err)
	}
	if _, err := gate.Write([]byte{smokeStartByte}); err != nil {
		t.Fatalf("release smoke watchdog startup gate: %v", err)
	}
	return child
}

func (c *smokeWatchdog) wait(t *testing.T) (string, error) {
	t.Helper()
	select {
	case <-c.done:
		return c.output.String(), c.err
	case <-time.After(smokeTimeout):
		t.Fatal("smoke watchdog did not exit")
		return "", nil
	}
}

func (c *smokeWatchdog) activeProcesses(t *testing.T) uint32 {
	t.Helper()
	// Win32 JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, including nested jobs.
	var accounting struct {
		times               [4]int64
		totalPageFaultCount uint32
		totalProcesses      uint32
		activeProcesses     uint32
		totalTerminated     uint32
	}
	if err := windows.QueryInformationJobObject(c.job, windows.JobObjectBasicAccountingInformation,
		uintptr(unsafe.Pointer(&accounting)), uint32(unsafe.Sizeof(accounting)), nil); err != nil {
		t.Fatalf("query smoke job accounting: %v", err)
	}
	return accounting.activeProcesses
}

func (c *smokeWatchdog) requireEmptyJob(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		active := c.activeProcesses(t)
		if active == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("smoke job still has %d active processes after shutdown", active)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
