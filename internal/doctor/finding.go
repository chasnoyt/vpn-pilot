package doctor

import "singbox-watchdog/internal/events"

// Level ranks a Finding by severity. Higher = worse.
//
// LevelInfo   — advisory; doctor ran, everything OK, and there's something
//
//	informational to mention (e.g. "tun.interface_name in
//	sing-box config matches singbox.tun_adapters — good").
//
// LevelWarn   — non-fatal; config will load and run, but something is off
//
//	(physical NIC in tun_adapters, adapter not visible right
//	now, bind_interface coverage gap). Pre-flight does not
//	abort on WARN.
//
// LevelError  — pre-flight aborts unless --no-doctor. Config is clearly
//
//	broken in a way the main program can't recover from
//	(sing-box binary missing, bad port number in proxy client).
type Level int

const (
	LevelInfo Level = iota
	LevelWarn
	LevelError
)

func (l Level) String() string {
	switch l {
	case LevelInfo:
		return "INFO"
	case LevelWarn:
		return "WARN"
	case LevelError:
		return "ERROR"
	}
	return "?"
}

// AsLogLevel maps a doctor Level to an events.Level for forwarding findings
// into bus.Logs. INFO findings go to LvlInfo (visible in TUI/stdout but not
// alarming); the others map 1:1.
func (l Level) AsLogLevel() events.Level {
	switch l {
	case LevelInfo:
		return events.LvlInfo
	case LevelWarn:
		return events.LvlWarn
	case LevelError:
		return events.LvlError
	}
	return events.LvlInfo
}

// Finding is one diagnostic result. Field points at the config key that's
// wrong (e.g. "singbox.path", "clients.ac-corp.adapter"); Message describes
// what's wrong; Suggestion is optional remediation guidance shown to the
// user. Client is the client name when the finding is per-client (for TUI
// attribution via EventConfigChecked).
type Finding struct {
	Level      Level
	Field      string
	Message    string
	Suggestion string
	Client     string
}

// HasErrors reports whether any finding in the slice is LevelError.
func HasErrors(findings []Finding) bool {
	for _, f := range findings {
		if f.Level == LevelError {
			return true
		}
	}
	return false
}

// HasWarnings reports whether any finding in the slice is LevelWarn or worse.
func HasWarnings(findings []Finding) bool {
	for _, f := range findings {
		if f.Level >= LevelWarn {
			return true
		}
	}
	return false
}
