// Package notify raises a desktop notification for the small set of runtime
// findings the user must see while looking at something else.
//
// Why this exists (2026-09-16): the loopback-bypass watcher named a live leak
// — the browser talking to the underlay's proxy directly, and the system proxy
// pointing away from the pilot — within a minute of each starting, at WARN and
// then ERROR. The user learned about both an hour later, from a website
// showing an unexpected address, because the findings lived in the pilot's TUI
// and the user was in a browser. A finding nobody is looking at is not a
// finding; for the class "your traffic is leaving outside the VPN right now" a
// log line is the wrong medium.
//
// Deliberately narrow. This is the first place the pilot interrupts the user,
// so it is reserved for severe, actionable, self-clearing conditions and rate
// limited by the caller. Everything else stays in the log and the TUI.
package notify

// Notifier sends one desktop notification. Implementations must not block the
// caller for long and must never panic: a failed notification is a lost
// nicety, not an incident.
type Notifier func(title, body string)

// Nop is the notifier used when desktop notification is unavailable or
// disabled. Named rather than inlined so a nil check never has to guard the
// call site.
func Nop(string, string) {}
