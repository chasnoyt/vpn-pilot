package orchestrator

import (
	"context"
	"fmt"
	"time"

	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/probe"
	"singbox-watchdog/internal/sbgen"
)

// Hot profile switching (singbox.profile_switch: hot). sbgen renders the
// union of all profiles plus the pilot-egress selector, so every profile
// renders byte-identical JSON; a profile switch then flips the selector
// through the clash_api instead of restarting sing-box (TUN stays up, no
// route churn). The restart path stays as the fallback whenever the flip
// cannot be performed.

// clashSelectorClient is the narrow clash_api surface hot switching needs.
// Implemented by *probe.ClashClient; tests inject fakes via clashFactory.
type clashSelectorClient interface {
	SelectorNow(ctx context.Context, tag string) (string, error)
	SwitchSelector(ctx context.Context, tag, outbound string) error
}

// egressSelectorGuardInterval paces the selector guard loop. Package var so
// tests can compress it.
var egressSelectorGuardInterval = 10 * time.Second

// selectorCallTimeout bounds a single clash_api round-trip. The API is
// loopback-bound, so anything slower means sing-box is down or wedged.
const selectorCallTimeout = 3 * time.Second

// clashSelector returns the clash client used for selector operations, or
// nil when clash_api is disabled. Test seam: clashFactory.
func (o *Orchestrator) clashSelector() clashSelectorClient {
	if o.clashFactory != nil {
		return o.clashFactory()
	}
	if c := probe.NewClashClient(o.cfg()); c != nil {
		return c
	}
	return nil
}

// assertEgressSelector makes the running sing-box's pilot-egress selector
// match the desired egress for `profile`. Returns true when the selector is
// already right, was flipped successfully, or does not apply (restart mode);
// false tells the caller to fall back to a sing-box restart.
func (o *Orchestrator) assertEgressSelector(ctx context.Context, profile string) bool {
	if !o.cfg().HotProfileSwitch() {
		return true
	}
	desired, err := sbgen.DesiredEgress(o.cfg(), profile)
	if err != nil {
		return false
	}
	client := o.clashSelector()
	if client == nil {
		return false
	}
	cctx, cancel := context.WithTimeout(ctx, selectorCallTimeout)
	defer cancel()
	if now, err := client.SelectorNow(cctx, sbgen.EgressSelectorTag); err == nil && now == desired {
		return true
	}
	if err := client.SwitchSelector(cctx, sbgen.EgressSelectorTag, desired); err != nil {
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("hot profile switch: selector flip to %q failed (%v) — falling back to sing-box restart", desired, err))
		return false
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("hot profile switch: egress selector → %q (sing-box kept running)", desired))
	return true
}

// selectorGuardState latches the failure log so a persistently broken
// clash_api warns once per episode instead of every tick.
type selectorGuardState struct {
	failedLogged bool
}

// startEgressSelectorGuard launches the selector re-assert loop. A sing-box
// (re)start boots the selector at its JSON default (the default profile's
// egress) and the clash_api is a loopback control surface others could poke,
// so the guard re-asserts the ACTIVE profile's egress: on every profile push
// and every interval tick. Returns the profile-update channel, or nil when
// hot switching is off.
//
// Recovery discipline (guards-recovery.md): detection is a read of our own
// declared state vs the API's answer — no heuristics; the action re-asserts
// supervisor-owned state and never touches third-party clients; an
// unreachable clash_api (sing-box starting/down) is a liveness matter other
// surfaces already report, so the guard stays silent on read errors.
func (o *Orchestrator) startEgressSelectorGuard(ctx context.Context, profile string) chan<- string {
	if o.cfg() == nil || !o.cfg().HotProfileSwitch() {
		return nil
	}
	updates := make(chan string, 1)
	go func() {
		active := profile
		state := &selectorGuardState{}
		ticker := time.NewTicker(egressSelectorGuardInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-updates:
				if p != "" {
					active = p
				}
				o.reassertEgressSelector(ctx, active, state)
			case <-ticker.C:
				o.reassertEgressSelector(ctx, active, state)
			}
		}
	}()
	return updates
}

// reassertEgressSelector is the guard-loop body: correct selector drift,
// quietly skip when sing-box is unreachable, log flips and (once) failures.
func (o *Orchestrator) reassertEgressSelector(ctx context.Context, profile string, state *selectorGuardState) {
	desired, err := sbgen.DesiredEgress(o.cfg(), profile)
	if err != nil {
		return
	}
	client := o.clashSelector()
	if client == nil {
		return
	}
	cctx, cancel := context.WithTimeout(ctx, selectorCallTimeout)
	defer cancel()
	now, err := client.SelectorNow(cctx, sbgen.EgressSelectorTag)
	if err != nil || now == desired {
		return
	}
	if err := client.SwitchSelector(cctx, sbgen.EgressSelectorTag, desired); err != nil {
		if !state.failedLogged {
			state.failedLogged = true
			logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("egress selector guard: flip %q → %q failed: %v", now, desired, err))
		}
		return
	}
	state.failedLogged = false
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("egress selector guard: re-asserted %q (selector was %q)", desired, now))
}
