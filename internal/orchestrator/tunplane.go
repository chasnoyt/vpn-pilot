package orchestrator

import (
	"context"
	"time"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

// Runtime TUN TCP-plane watch (B133.detect trigger surface).
//
// The doctor's checkTUNTCPPlane is the only detector for "UDP through the
// pilot's TUN works, TCP never connects" — but doctor runs pre-flight, before
// sing-box starts, when the TUN is still down and the check is contractually
// silent. After that it re-runs only on the manual [d] hotkey or a profile
// switch, so on the typical boot path the one check built for B133 never
// fires. This watcher gives it a trigger surface: one probe shortly after
// every sing-box (re)start and a slow periodic re-probe for mid-session
// failures.
//
// Alert-only by canon (guards-recovery.md): the finding raises a RuntimeAlert
// and logs; it never restarts sing-box (a restart was tried against this exact
// symptom on 2026-07-27 and did not clear it) and never blocks startup.
// tunprobe's own contract keeps the watcher honest while sing-box is down:
// both legs failing produces no finding, so a stopped tunnel degrades to
// silence, and a standing alert is cleared rather than left to outlive its
// evidence.

// Pacing. Package vars so tests compress them.
var (
	// tunPlaneProbeInterval is the steady-state cadence. The failure this
	// hunts persisted for 13+ days unnoticed; minutes of detection latency are
	// irrelevant next to the cost of a false alarm, so the loop stays slow.
	tunPlaneProbeInterval = 5 * time.Minute
	// tunPlaneSettleDelay runs after a (re)start kick before the first probe.
	// AGENTS.md: runtime probes are not to be judged for ~25s after start —
	// sing-box and the guards are still settling.
	tunPlaneSettleDelay = 40 * time.Second
	// tunPlaneConfirmDelay separates the two probes that must BOTH see a dead
	// TCP plane before the alert raises. One probe is not a verdict: a host
	// that freezes user threads for seconds (guards-recovery.md, 2026-07-30)
	// can time out a TCP leg while the UDP answer from milliseconds earlier
	// still reads "alive".
	tunPlaneConfirmDelay = 10 * time.Second
)

// tunPlaneAlertField keys the attention-queue upsert. The UI picks its
// call-to-action by Field (ui-attention.md); the generic `contains "tun"`
// keyword branch would read this finding's copy as a proxy-client TUN problem
// and advise turning a TUN off — the opposite of useful here.
const tunPlaneAlertField = "runtime.tun.tcp_plane"

// SetTUNPlaneCheck wires the doctor's TUN TCP-plane check closure. Call before
// Run; nil disables the watcher. Injected from main like SetDoctor so the
// orchestrator does not import internal/doctor. The closure returns the
// converted findings of exactly one check: empty = healthy or not provable
// (TUN down, probe unwired), non-empty = TCP plane demonstrably dead.
func (o *Orchestrator) SetTUNPlaneCheck(fn func() []events.ConfigFinding) {
	o.tunPlaneCheck = fn
}

// kickTUNPlaneWatch asks the watcher for an out-of-cycle probe (after the
// settle delay). Non-blocking and nil-safe: tests that construct Orchestrator
// directly never create the channel, and a send on a nil channel is never
// ready, so the default arm wins.
func (o *Orchestrator) kickTUNPlaneWatch() {
	select {
	case o.tunPlaneKickCh <- struct{}{}:
	default:
	}
}

// startTUNPlaneWatch launches the watcher goroutine. No-op when no check is
// wired (headless tests, manual-mode setups that never set the seam).
func (o *Orchestrator) startTUNPlaneWatch(ctx context.Context) {
	if o.tunPlaneCheck == nil {
		return
	}
	go func() {
		raised := false
		ticker := time.NewTicker(tunPlaneProbeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-o.tunPlaneKickCh:
				if !sleepCtx(ctx, tunPlaneSettleDelay) {
					return
				}
				raised = o.assertTUNPlane(ctx, raised)
			case <-ticker.C:
				raised = o.assertTUNPlane(ctx, raised)
			}
		}
	}()
}

// assertTUNPlane runs one confirm-gated observation and returns the new
// raised state. Raise happens once per episode (the attention queue upserts by
// Field, re-sending the same finding every tick is noise); clear happens on
// the first healthy observation, because an alert that outlives its cause
// devalues the whole queue.
func (o *Orchestrator) assertTUNPlane(ctx context.Context, raised bool) bool {
	findings := o.tunPlaneCheck()
	if len(findings) == 0 {
		if raised {
			o.clearTUNPlaneAlert()
		}
		return false
	}
	// Second opinion before raising: a single timed-out TCP leg can be the
	// host stalling this goroutine rather than the plane dying.
	if !sleepCtx(ctx, tunPlaneConfirmDelay) {
		return raised
	}
	confirm := o.tunPlaneCheck()
	if len(confirm) == 0 {
		if raised {
			o.clearTUNPlaneAlert()
		}
		return false
	}
	if raised {
		return true
	}
	f := confirm[0]
	f.Field = tunPlaneAlertField
	o.emitRuntimeAlert(f)
	logger.ForwardRuntimeAlert(o.log, o.bus, f)
	return true
}

// clearTUNPlaneAlert retracts the finding. The wording must not claim more than
// the check proved: the doctor returns no finding both when TCP connects again
// AND when nothing answers at all (TUN down, both legs silent) — so a clear at
// wake-from-sleep or mid-restart is not evidence that the plane healed. Reading
// six "answers again" lines as six recoveries sent the 2026-09-02 root-cause
// hunt down a false "alive for 5 minutes after wake" trail.
func (o *Orchestrator) clearTUNPlaneAlert() {
	f := events.ConfigFinding{
		Level:      events.SevInfo,
		Field:      tunPlaneAlertField,
		Message:    "sing-box TUN TCP-plane finding no longer reproduces (TCP to the TUN peer connects again, or the TUN is down and nothing answers)",
		Suggestion: "no action needed",
	}
	o.emitRuntimeAlert(f)
	logger.ForwardRuntimeAlert(o.log, o.bus, f)
}

// sleepCtx sleeps d or until ctx cancels; false means the context won.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
