package orchestrator

import (
	"context"
	"fmt"
	"os"
	"sync"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/sbgen"
)

// Rule-set reload repair (B265). sing-box re-reads a local rule-set file once
// per change notification and never retries: when that one open() fails
// ("being used by another process" — another program holds the file for a
// moment), it logs an ERROR and keeps the PREVIOUS rules. The file itself is
// correct by then, so the guards' compare-before-write sees no drift and never
// touches it again, and the stale rules live until the next real transition.
//
// Seen in practice: a tunnel reconnected, the disarm of its DNS fallback set
// was lost this way, and the internal names kept resolving through the public
// server (NXDOMAIN) for hours with the tunnel up.
//
// The repair is driven by sing-box's own error line, not by a guess: each
// failed reload schedules one rewrite of the same bytes, which produces a new
// change notification. A rewrite that collides again prints another line and
// schedules the next attempt, further apart.

// ruleSetFileMu serialises every write of a rule-set file, so a repair can
// never put back bytes a guard loop has just replaced.
var ruleSetFileMu sync.Mutex

var (
	// ruleSetRepairDelay is the pause before the first rewrite; it doubles per
	// attempt up to ruleSetRepairMaxDelay.
	ruleSetRepairDelay    = time.Second
	ruleSetRepairMaxDelay = 30 * time.Second
	// ruleSetRepairQuiet without a failure ends the episode: the next one
	// starts from the short delay again.
	ruleSetRepairQuiet = 2 * time.Minute
)

type ruleSetRepair struct {
	attempts int
	last     time.Time
	due      time.Time // zero = nothing scheduled
}

// noteRuleSetReloadFailure receives the tag of a rule-set sing-box could not
// open. Called on the log pipeline's goroutine: it must not block.
func (o *Orchestrator) noteRuleSetReloadFailure(tag string) {
	select {
	case o.ruleSetReloadCh <- tag:
	default:
	}
}

// startRuleSetRepairLoop launches the repair loop. Auto config mode only: in
// manual mode the config does not reference the pilot's rule-set files.
func (o *Orchestrator) startRuleSetRepairLoop(ctx context.Context) {
	cfg := o.cfg()
	if cfg == nil || cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto || cfg.SingBox.EffectivePath == "" {
		return
	}
	o.goBackgroundWriter(func() {
		repairs := map[string]*ruleSetRepair{}
		for {
			var wake <-chan time.Time
			if wait, ok := nextRuleSetRepair(repairs, time.Now()); ok {
				wake = time.After(wait)
			}
			select {
			case <-ctx.Done():
				return
			case tag := <-o.ruleSetReloadCh:
				scheduleRuleSetRepair(repairs, tag, time.Now())
			case <-wake:
				o.runRuleSetRepairs(repairs, time.Now())
			}
		}
	})
}

func scheduleRuleSetRepair(repairs map[string]*ruleSetRepair, tag string, now time.Time) {
	r := repairs[tag]
	if r == nil || now.Sub(r.last) > ruleSetRepairQuiet {
		r = &ruleSetRepair{}
		repairs[tag] = r
	}
	r.last = now
	if !r.due.IsZero() {
		return
	}
	delay := ruleSetRepairMaxDelay
	if r.attempts < 16 {
		delay = min(ruleSetRepairDelay<<r.attempts, ruleSetRepairMaxDelay)
	}
	r.attempts++
	r.due = now.Add(delay)
}

func nextRuleSetRepair(repairs map[string]*ruleSetRepair, now time.Time) (time.Duration, bool) {
	var next time.Time
	for _, r := range repairs {
		if !r.due.IsZero() && (next.IsZero() || r.due.Before(next)) {
			next = r.due
		}
	}
	if next.IsZero() {
		return 0, false
	}
	return max(next.Sub(now), 0), true
}

func (o *Orchestrator) runRuleSetRepairs(repairs map[string]*ruleSetRepair, now time.Time) {
	for tag, r := range repairs {
		if r.due.IsZero() || r.due.After(now) {
			continue
		}
		r.due = time.Time{}
		path := ruleSetPathForTag(o.cfg(), tag)
		if path == "" {
			delete(repairs, tag) // not ours: a rule-set from singbox.overrides
			continue
		}
		if err := touchRuleSet(path); err != nil {
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("rule-set %s: sing-box keeps its previous rules and the file could not be rewritten: %v — trying again", tag, err))
			// Our own write failed, so sing-box saw no change and will not
			// print another line: schedule the next attempt ourselves.
			scheduleRuleSetRepair(repairs, tag, now)
			continue
		}
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			fmt.Sprintf("rule-set %s: sing-box could not open the file and kept its previous rules — rewritten so it reloads (attempt %d)", tag, r.attempts))
	}
}

// ruleSetPathForTag maps a rule-set tag to the supervisor-owned file behind
// it; "" for a tag the pilot does not maintain.
func ruleSetPathForTag(cfg *config.Config, tag string) string {
	if cfg == nil {
		return ""
	}
	switch tag {
	case sbgen.FailClosedRuleSetTag:
		return sbgen.FailClosedRuleSetPath(cfg)
	case sbgen.FailClosedDNSRuleSetTag:
		return sbgen.FailClosedDNSRuleSetPath(cfg)
	case sbgen.DNSResolverRuleSetTag:
		return sbgen.DNSResolverRuleSetPath(cfg)
	case sbgen.ClientEndpointRuleSetTag:
		return sbgen.ClientEndpointRuleSetPath(cfg)
	}
	for _, client := range sbgen.FailClosedDNSFallbackClients(cfg) {
		if tag == sbgen.FailClosedDNSFallbackRuleSetTag(client) {
			return sbgen.FailClosedDNSFallbackRuleSetPath(cfg, client)
		}
	}
	return ""
}

// touchRuleSet overwrites the file with its own bytes, in place and without
// truncating: the change notification fires, and a reader can never catch a
// half-written file.
func touchRuleSet(path string) error {
	ruleSetFileMu.Lock()
	defer ruleSetFileMu.Unlock()
	body, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if _, err := f.WriteAt(body, 0); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
