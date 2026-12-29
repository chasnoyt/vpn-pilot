package orchestrator

import (
	"fmt"
	"time"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

// bgWriterJoinTimeout bounds how long Run waits for its file-writing guard
// loops after cancelling them. Their passes are native calls (adapter tables,
// TCP table) plus one small file write, so they finish in milliseconds; the
// bound only keeps shutdown finite on a host whose syscalls stall.
var bgWriterJoinTimeout = 5 * time.Second

// goBackgroundWriter runs fn as a guard loop that writes files next to the
// effective config (dynamic bypass, fail-closed rule-sets). Run joins every
// such loop before it returns: a pass that was mid-way at the cancel used to
// land its file after Run had returned, which is also after a test's TempDir
// cleanup ("TempDir RemoveAll cleanup: ... The directory is not empty").
func (o *Orchestrator) goBackgroundWriter(fn func()) {
	o.bgWriters.Add(1)
	go func() {
		defer o.bgWriters.Done()
		fn()
	}()
}

// joinBackgroundWriters waits for the loops started by goBackgroundWriter,
// at most bgWriterJoinTimeout. Call it after the run context is cancelled.
func (o *Orchestrator) joinBackgroundWriters() {
	done := make(chan struct{})
	go func() {
		o.bgWriters.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(bgWriterJoinTimeout):
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("shutdown: a rule-set writer loop was still running %s after the stop — returning without it", bgWriterJoinTimeout))
	}
}
