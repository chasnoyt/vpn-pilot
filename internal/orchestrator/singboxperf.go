package orchestrator

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/probe"
	"singbox-watchdog/internal/winproc"
)

// Sing-box CPU/connection sampler — observation-only (new health surfaces
// start alert-only, guards-recovery.md). Motivation (diagnosis 2026-08-30):
// during a default-egress outage sing-box burned CPU on work that produces
// zero log lines at log_level error — per-connection process lookups and
// conn-track churn from an unpaced client retry storm — so the incident left
// no CPU record anywhere (karing-watch samples only karing; pprof is not
// exposed). This loop writes the missing time series into watchdog.log: one
// debug line per tick, escalating to a rate-limited WARN when sing-box's CPU
// share crosses singboxPerfWarnPercent. No recovery action, no chip.

// singboxPerfInterval paces the sampler. Package var so tests compress it.
var singboxPerfInterval = 30 * time.Second

// singboxPerfWarnPercent is the CPU share (of one core) above which the
// sampler logs at WARN instead of debug. 25% of a core is ~5x the measured
// steady-state average (4.8% over 4.9 days on the reference box).
var singboxPerfWarnPercent = 25.0

// singboxPerfWarnCooldown rate-limits consecutive WARN lines; the debug
// series continues regardless, so forensics lose nothing.
var singboxPerfWarnCooldown = 10 * time.Minute

type singboxPerfState struct {
	pid      uint32
	cpu      time.Duration
	at       time.Time
	lastWarn time.Time
}

// startSingBoxPerfLoop launches the sampler. Runs in every config mode as
// long as a sing-box binary path is known — the sample is two syscalls plus
// one loopback clash_api call.
func (o *Orchestrator) startSingBoxPerfLoop(ctx context.Context) {
	if o.cfg() == nil {
		return
	}
	go func() {
		state := &singboxPerfState{}
		self := &selfPerfState{}
		ticker := time.NewTicker(singboxPerfInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// Self first: the sing-box sample makes a clash_api call that
				// has stalled for most of a minute during an outage.
				o.sampleSelfPerf(ctx, self)
				o.sampleSingBoxPerf(ctx, state)
			}
		}
	}()
}

// sampleSingBoxPerf takes one sample. Silent when sing-box is not running or
// the platform cannot report process times — an absent series is the honest
// signal there, not a synthetic zero.
func (o *Orchestrator) sampleSingBoxPerf(ctx context.Context, state *singboxPerfState) {
	pid := o.findSingBoxPID()
	if pid == 0 {
		state.pid = 0
		return
	}
	cpu, err := winproc.ProcessCPUTime(pid)
	if err != nil {
		return
	}
	now := time.Now()
	prev := *state
	state.pid = pid
	state.cpu = cpu
	state.at = now
	// First sample for this PID (fresh start or sing-box restart): baseline
	// only, no rate to report yet.
	if prev.pid != pid || prev.at.IsZero() {
		return
	}
	wall := now.Sub(prev.at)
	if wall <= 0 {
		return
	}
	pct := float64(cpu-prev.cpu) / float64(wall) * 100
	conns := -1
	if c := probe.NewClashClient(o.cfg()); c != nil {
		cctx, cancel := context.WithTimeout(ctx, selectorCallTimeout)
		snap := c.Snapshot(cctx)
		cancel()
		if snap.Err == "" {
			conns = len(snap.Connections)
		}
	}
	line := fmt.Sprintf("singbox perf: cpu=%.1f%% (%s over %s) conns=%s pid=%d",
		pct, (cpu - prev.cpu).Round(10*time.Millisecond), wall.Round(time.Second), formatConns(conns), pid)
	if pct >= singboxPerfWarnPercent && now.Sub(state.lastWarn) >= singboxPerfWarnCooldown {
		state.lastWarn = now
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			line+" — sustained load usually means an unpaced reject/retry storm; check fail-closed state and the underlay clients")
		return
	}
	logger.Forward(o.log, o.bus, events.LvlDebug, events.SrcSupervisor, "", line)
}

func formatConns(n int) string {
	if n < 0 {
		return "?"
	}
	return fmt.Sprint(n)
}

// findSingBoxPID locates the running sing-box by executable identity: prefer
// a full-path match against the configured binary, fall back to the base
// name. Toolhelp32 snapshot costs ~2 ms — fine at this cadence, and it works
// regardless of who spawned the process (survives watchdog restarts adopting
// an already-running sing-box).
func (o *Orchestrator) findSingBoxPID() uint32 {
	procs, err := winproc.Snapshot()
	if err != nil {
		return 0
	}
	wantPath := ""
	if p, err := filepath.Abs(o.cfg().SingBox.Path); err == nil {
		wantPath = strings.ToLower(filepath.Clean(p))
	}
	wantName := strings.ToLower(strings.TrimSuffix(filepath.Base(o.cfg().SingBox.Path), ".exe"))
	if wantName == "" || wantName == "." {
		wantName = "sing-box"
	}
	var byName uint32
	for _, p := range procs {
		if wantPath != "" && p.Path != "" && strings.ToLower(filepath.Clean(p.Path)) == wantPath {
			return p.PID
		}
		if byName == 0 && strings.EqualFold(p.Name, wantName) {
			byName = p.PID
		}
	}
	return byName
}
