package doctor

import (
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/leakwatch"
)

// checkLoopbackLeak reports processes that reach an underlay's local proxy
// port directly, and pilot inbound ports that sing-box does not actually hold.
//
// Why doctor carries this at all, when leakwatch already watches it
// continuously (2026-09-15): the watch loop only exists while the watchdog
// runs, and the question "is anything bypassing me right now" is exactly what
// an operator asks on demand, mid-incident, before deciding whether a
// surprising exit IP is a routing bug or an application talking past the
// pilot. Both callers share leakwatch's sampling and wording, so a finding
// reads identically in the TUI and in `task doctor`.
//
// The check is observation-only and silent on a clean machine. It is skipped
// when the System seam does not provide a sampler (tests that do not exercise
// it, non-Windows builds).
func checkLoopbackLeak(cfg *config.Config, sys System) []Finding {
	if cfg == nil || sys.LeakReport == nil {
		return nil
	}
	doors := leakwatch.DoorsForConfig(cfg)
	seats := leakwatch.SeatsForConfig(cfg)
	if len(doors) == 0 && len(seats) == 0 {
		return nil
	}
	rep, ok := sys.LeakReport(cfg, doors, seats)
	if !ok || !rep.Sampled {
		// An unreadable TCP table is not evidence of a clean machine; say
		// nothing rather than imply "no leaks".
		return nil
	}

	var out []Finding
	for _, f := range leakwatch.Findings(rep, leakwatch.ExpectedSeatHolder(cfg)) {
		// Always WARN, never ERROR: doctor's LevelError aborts pre-flight, and
		// a leaking application is a reason to tell the operator, never a
		// reason to refuse to start the pilot — refusing would leave the
		// machine with no routing at all, which is strictly worse than routing
		// that one application is sidestepping.
		out = append(out, Finding{
			Level:      LevelWarn,
			Field:      f.Field,
			Client:     f.Client,
			Message:    f.Message,
			Suggestion: f.Suggestion,
		})
	}
	return out
}
