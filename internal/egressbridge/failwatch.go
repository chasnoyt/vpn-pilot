package egressbridge

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/events"
)

// FailClosedField is the RuntimeAlert Field for "the bridge is refusing its
// consumers". Exported because the UI picks its call-to-action by Field rather
// than by keyword (.claude/rules/ui-attention.md): this finding's copy contains
// the word "egress", and the generic `contains "egress"` branch would otherwise
// claim it and advise checking an outbound endpoint — which is not what failed.
const FailClosedField = "runtime.egress_bridge.fail_closed"

// failWindow / failBurst define "the bridge is refusing its consumer", as
// opposed to "one request lost a race with a sing-box restart".
//
// A single fail-closed is deliberately not a finding: HoldTimeout already rides
// out a restart, and a request arriving one tick too early is a short stall the
// consumer retries through. The rate is what separates that from an outage.
// Measured on this box over 2026-07-30/31, every burst a human actually noticed
// was dense — 62 refusals inside 2s, 28 in 2s, 20 in 5s, 10 in 1s — while the
// quiet baseline was isolated singles hours apart. Five inside a minute sits
// well above that baseline and still means five separate consumer requests died.
const (
	failWindow = time.Minute
	failBurst  = 5

	// failBlackoutBurst escalates to SevError. At this rate the front is not
	// dropping the occasional request, it is down: nothing the consumer sends
	// is getting through, which is a different sentence for the user to read.
	failBlackoutBurst = 25

	// failAlertCooldown rate-limits a repeat of the SAME level. Escalation
	// ignores it (see raiseLocked) — a level change is new information, and
	// waiting ten minutes while traffic is already breaking is precisely the
	// failure mode this finding exists to report. Held equal to
	// proxyhealth.alertCooldown on purpose: one observation, two vantage points.
	failAlertCooldown = 10 * time.Minute
)

// failEvent is one refused CONNECT: when it happened and what the consumer was
// asking for. The target is carried because "62 refusals, one target" (that
// host's route is broken) and "62 refusals, twelve targets" (the whole egress
// is down) are different incidents wearing the same count.
type failEvent struct {
	at     time.Time
	target string
}

// alertFn publishes the finding. Production wires it to the bus plus the log;
// tests substitute a collector. A nil alertFn reduces the watch to bookkeeping.
type alertFn func(events.ConfigFinding)

// failWatch turns individual fail-closed events into one rate-based finding.
//
// It owns no timer: every decision is taken on a request that already arrived.
// An idle bridge therefore costs nothing, and — the point of the design — an
// idle bridge never clears an alert on the strength of silence.
type failWatch struct {
	mu     sync.Mutex
	fails  []failEvent
	raised bool
	level  events.Severity
	lastAt time.Time

	listen   string
	upstream string
	hold     time.Duration

	now   func() time.Time
	alert alertFn
}

func newFailWatch(listen, upstream string, hold time.Duration, alert alertFn) *failWatch {
	return &failWatch{listen: listen, upstream: upstream, hold: hold, alert: alert}
}

func (w *failWatch) clock() time.Time {
	if w.now != nil {
		return w.now()
	}
	return time.Now()
}

// noteFailure records one refused CONNECT and raises or escalates the finding
// once the window crosses a threshold. Safe for concurrent use: the bridge
// serves every CONNECT on its own goroutine.
func (w *failWatch) noteFailure(target string) {
	if w == nil {
		return
	}
	now := w.clock()
	w.mu.Lock()
	w.fails = pruneFails(append(w.fails, failEvent{at: now, target: strings.TrimSpace(target)}), now)
	f, ok := w.raiseLocked(now)
	w.mu.Unlock()
	if ok {
		w.emit(f)
	}
}

// noteSuccess is the only thing that clears the finding. Draining is driven by
// served traffic rather than by elapsed time on purpose: "no refusals lately"
// is equally true when the consumer has given up entirely, and an alert that
// clears itself because nobody is asking any more reports recovery that did not
// happen.
func (w *failWatch) noteSuccess() {
	if w == nil {
		return
	}
	now := w.clock()
	w.mu.Lock()
	w.fails = pruneFails(w.fails, now)
	f, ok := w.clearLocked()
	w.mu.Unlock()
	if ok {
		w.emit(f)
	}
}

func (w *failWatch) raiseLocked(now time.Time) (events.ConfigFinding, bool) {
	n := len(w.fails)
	if n < failBurst {
		return events.ConfigFinding{}, false
	}
	lvl := events.SevWarn
	if n >= failBlackoutBurst {
		lvl = events.SevError
	}
	// Repeat of the same level waits out the cooldown; a rise in level does not.
	if w.raised && lvl <= w.level && now.Sub(w.lastAt) < failAlertCooldown {
		return events.ConfigFinding{}, false
	}
	w.raised, w.level, w.lastAt = true, lvl, now
	return events.ConfigFinding{
		Level:      lvl,
		Field:      FailClosedField,
		Message:    w.messageLocked(now),
		Suggestion: failSuggestion(lvl, w.listen),
	}, true
}

func (w *failWatch) clearLocked() (events.ConfigFinding, bool) {
	if !w.raised || len(w.fails) >= failBurst {
		return events.ConfigFinding{}, false
	}
	w.raised = false
	w.level = events.SevInfo
	w.lastAt = time.Time{}
	return events.ConfigFinding{
		Level:   events.SevInfo,
		Field:   FailClosedField,
		Message: fmt.Sprintf("egress bridge %s is serving again — under %d refusals in the last %s", w.listen, failBurst, shortDur(failWindow)),
		// SevInfo is the upsert-clear signal; the CTA slot still has to say
		// something, and "none" is the honest content for a resolved finding.
		Suggestion: "no action needed",
	}, true
}

// messageLocked fills the INFO role: observed facts, no imperative (the CTA
// lives in Suggestion — .claude/rules/ui-attention.md).
func (w *failWatch) messageLocked(now time.Time) string {
	n := len(w.fails)
	span := now.Sub(w.fails[0].at)
	return fmt.Sprintf(
		"egress bridge %s refused %d consumer request(s) in the last %s (%d distinct target(s), latest %s) — sing-box %s did not answer a CONNECT within the %s hold, so every one of those requests got 502",
		w.listen, n, shortDur(span), distinctTargets(w.fails), w.fails[n-1].target, w.upstream, shortDur(w.hold))
}

// failSuggestion fills the CTA role: imperative, verb-led, no restatement of
// the facts already carried by Message.
func failSuggestion(lvl events.Severity, listen string) string {
	if lvl >= events.SevError {
		return fmt.Sprintf("restart sing-box or the underlay it routes through — every consumer on %s is getting 502 right now", listen)
	}
	return fmt.Sprintf("check sing-box and the underlay behind it — the bridge fails closed by design, so consumers on %s get 502 rather than leaking around the tunnel", listen)
}

func (w *failWatch) emit(f events.ConfigFinding) {
	if w.alert != nil {
		w.alert(f)
	}
}

func pruneFails(in []failEvent, now time.Time) []failEvent {
	cut := now.Add(-failWindow)
	out := in[:0]
	for _, f := range in {
		if f.at.After(cut) {
			out = append(out, f)
		}
	}
	return out
}

func distinctTargets(in []failEvent) int {
	seen := make(map[string]struct{}, len(in))
	for _, f := range in {
		seen[f.target] = struct{}{}
	}
	return len(seen)
}

// shortDur renders sub-second spans in ms and the rest in seconds/minutes — an
// operator reads "2s" and "1.5m", never "2.013847s".
func shortDur(d time.Duration) string {
	switch {
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Round(time.Millisecond)/time.Millisecond)
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Round(time.Second)/time.Second))
	default:
		return fmt.Sprintf("%.1fm", d.Minutes())
	}
}
