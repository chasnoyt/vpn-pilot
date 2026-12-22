package main

import (
	"fmt"
	"path/filepath"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

// abandonAlertField is the attention-queue identity of the finding; the UI
// matches it Field-first (ui/attention.go spells the literal out).
const abandonAlertField = "runtime.host.process_abandoned"

// abandonFinding turns a boundedexec event into the alert to publish:
// raise on every abandon, clear once no abandoned process is left. ok=false
// means nothing to publish (a late exit while others are still held).
func abandonFinding(e boundedexec.Event, outstanding int) (events.ConfigFinding, bool) {
	name := filepath.Base(e.Path)
	if !e.Exited {
		msg := fmt.Sprintf("%s (pid %d) did not exit after it was killed — the host kernel or a driver holds it; "+
			"the pilot gave up waiting and carries on", name, e.PID)
		if e.Err != nil {
			msg = fmt.Sprintf("%s (pid %d) did not exit %s after it was killed — the host kernel or a driver holds it; "+
				"the pilot gave up waiting and carries on", name, e.PID, e.Err.Waited.Round(100*time.Millisecond))
		}
		if outstanding > 1 {
			msg += fmt.Sprintf(" (%d such processes now)", outstanding)
		}
		return events.ConfigFinding{
			Level:      events.SevError,
			Field:      abandonAlertField,
			Message:    msg,
			Suggestion: "Reboot Windows when convenient — until then helper commands may keep hanging (check the nonpaged pool in Task Manager)",
		}, true
	}
	if outstanding > 0 {
		return events.ConfigFinding{}, false
	}
	return events.ConfigFinding{
		Level:   events.SevInfo,
		Field:   abandonAlertField,
		Message: fmt.Sprintf("abandoned %s (pid %d) exited %s later — no abandoned helper left", name, e.PID, e.After.Round(time.Second)),
	}, true
}

// installAbandonReporter routes boundedexec's abandon events to the log and
// the attention queue. The returned func uninstalls it.
func installAbandonReporter(log zerolog.Logger, bus *events.Bus) func() {
	boundedexec.SetAbandonHook(func(e boundedexec.Event) {
		if e.Exited {
			logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
				fmt.Sprintf("helper process %s (pid %d) abandoned %s ago has exited",
					filepath.Base(e.Path), e.PID, e.After.Round(time.Second)))
		}
		f, ok := abandonFinding(e, boundedexec.Abandoned())
		if !ok {
			return
		}
		bus.Publish(events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: f})
		logger.ForwardRuntimeAlert(log, bus, f)
	})
	return func() { boundedexec.SetAbandonHook(nil) }
}
