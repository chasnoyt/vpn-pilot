//go:build windows

package process

import "golang.org/x/sys/windows"

// pidAlive reports whether pid refers to a still-running process.
//
// OpenProcess alone is NOT a liveness check on Windows: a terminated process
// keeps its kernel object — and stays openable by PID — as long as any handle
// to it remains open (e.g. the parent that has not yet reaped it, or a job
// object). So the old "OpenProcess succeeds => alive" logic returned a false
// positive for processes that were already killed, which made the
// process-leak tests fail even though TerminateJobObject had done its job.
//
// A process handle becomes signaled the instant the process terminates, so we
// wait on it with a zero timeout: WAIT_OBJECT_0 => exited, WAIT_TIMEOUT =>
// still running.
func pidAlive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false // process object no longer exists
	}
	defer windows.CloseHandle(h)
	event, err := windows.WaitForSingleObject(h, 0)
	if err != nil {
		return true // can't tell — assume still alive rather than false-negative
	}
	return event != 0 // 0 == WAIT_OBJECT_0 (signaled => terminated)
}
