package orchestrator

import (
	"context"
	"fmt"
	"strings"
	"time"

	"singbox-watchdog/internal/egress"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

// startEgressVisibilityLoop launches the periodic public-IP / IPv6-leak probe
// goroutine. Returns a channel the orchestrator pushes the active profile name
// into on switch, or nil when egress visibility is disabled in config.
//
// Observation-only: never blocks traffic, restarts clients, or changes routing
// state. Emits events.EgressChecked on every tick (success or failure) and a
// RuntimeAlert on confirmed IPv6 leak / cleared leak.
func (o *Orchestrator) startEgressVisibilityLoop(ctx context.Context, profile string) profileUpdates {
	if o.cfg() == nil || !o.cfg().Egress.Enabled {
		return nil
	}
	updates := newProfileUpdates()
	interval := o.cfg().Egress.Interval
	if interval <= 0 {
		interval = 5 * time.Minute
	}
	timeout := o.cfg().Egress.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	lookuper := egress.NewLookuper(timeout)
	if u := o.cfg().Egress.PrimaryURL; u != "" {
		lookuper.PrimaryURL = u
	}
	if u := o.cfg().Egress.V6URL; u != "" {
		lookuper.V6URL = u
	}
	leakCheck := o.cfg().Egress.IPv6LeakCheck
	go func() {
		active := profile
		state := newEgressVisibilityState()
		emit := func() {
			if o.uplinkOffline() {
				return // see uplink_gate.go
			}
			lctx, cancel := context.WithTimeout(ctx, timeout+2*time.Second)
			info := lookuper.Lookup(lctx)
			cancel()
			o.publishEgressInfo(active, info, leakCheck, state)
		}
		emit()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		uw := o.newUplinkWatch()
		uplinkCh := uw.arm()
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-updates:
				if p != "" {
					active = p
				}
				o.forgetProfileEgress(state)
				emit()
			case <-ticker.C:
				emit()
			case <-uplinkCh:
				if uw.resumed() {
					emit()
				}
				uplinkCh = uw.arm()
			}
		}
	}()
	return updates
}

type egressVisibilityState struct {
	lastCountry       string
	v6LeakActive      bool
	geoMismatchActive bool
}

func newEgressVisibilityState() *egressVisibilityState {
	return &egressVisibilityState{}
}

// forgetProfileEgress drops what was learned about the previous profile's exit: a
// new one may have another country and expectation. Its geo alert is withdrawn, not
// just forgotten — nothing else would take it down. The IPv6 leak is a fact about
// the host and stays until a probe says otherwise.
func (o *Orchestrator) forgetProfileEgress(state *egressVisibilityState) {
	state.lastCountry = ""
	if state.geoMismatchActive {
		state.geoMismatchActive = false
		o.emitRuntimeAlert(events.ConfigFinding{Level: 0, Field: "egress.geo_mismatch", Message: "the profile this exit was expected for is no longer active"})
	}
}

func (o *Orchestrator) publishEgressInfo(profile string, info egress.Info, leakCheck bool, state *egressVisibilityState) {
	select {
	case o.bus.Events <- events.Event{Kind: events.EgressChecked, At: time.Now(), Profile: profile, Egress: info.ToEvent()}:
	default:
	}
	if info.Err != "" {
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			"egress lookup failed: "+info.Err)
		if leakCheck && info.IP6 != "" {
			o.checkIPv6Leak(info, state) // the IPv6 probe answered on its own
		}
		return
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		"egress visible as "+info.Summary())
	if state.lastCountry != "" && info.CountryCode != "" && state.lastCountry != info.CountryCode {
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			fmt.Sprintf("egress country changed: %s -> %s", state.lastCountry, info.CountryCode))
	}
	if info.CountryCode != "" {
		state.lastCountry = info.CountryCode
	}
	o.checkEgressGeoExpectation(profile, info, state)
	if leakCheck {
		o.checkIPv6Leak(info, state)
	}
}

func (o *Orchestrator) checkIPv6Leak(info egress.Info, state *egressVisibilityState) {
	leakNow := info.IP6 != "" && !o.cfg().TUNCarriesIPv6()
	switch {
	case leakNow && !state.v6LeakActive:
		state.v6LeakActive = true
		alert := events.ConfigFinding{
			Level:      1,
			Field:      "egress.ipv6_leak",
			Message:    fmt.Sprintf("IPv6 leak detected: public IPv6 %s reachable while sing-box TUN has no IPv6 address — traffic is egressing direct", info.IP6),
			Suggestion: "disable IPv6 on the host adapters, or take it into the TUN: add an IPv6 address at /inbounds/0/address/- (singbox.overrides.patches) and list 0.0.0.0/1, 128.0.0.0/1, ::/1 and 8000::/1 in singbox.tun_route_address",
		}
		o.emitRuntimeAlert(alert)
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			"IPv6 leak detected: "+info.IP6)
	case !leakNow && state.v6LeakActive:
		state.v6LeakActive = false
		clear := events.ConfigFinding{
			Level:   0,
			Field:   "egress.ipv6_leak",
			Message: "IPv6 leak cleared",
		}
		o.emitRuntimeAlert(clear)
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			"IPv6 leak cleared")
	}
}

// checkEgressGeoExpectation raises (or clears) an observation-only RuntimeAlert
// when the observed exit geo for the active profile does not match the
// configured egress.expect_by_profile entry (QW4) — e.g. a profile that
// must exit in one country but is currently showing the local ISP's geo. Never
// blocks traffic. A lookup error is a no-op so a transient failure does not
// clear a real mismatch.
func (o *Orchestrator) checkEgressGeoExpectation(profile string, info egress.Info, state *egressVisibilityState) {
	if o.cfg() == nil || info.Err != "" {
		return
	}
	exp, ok := o.cfg().Egress.ExpectByProfile[profile]
	if !ok {
		if state.geoMismatchActive {
			state.geoMismatchActive = false
			o.emitRuntimeAlert(events.ConfigFinding{Level: 0, Field: "egress.geo_mismatch", Message: "egress geo expectation no longer set"})
		}
		return
	}
	mismatch := ""
	switch {
	case exp.Country != "" && info.CountryCode != "" && !strings.EqualFold(info.CountryCode, exp.Country):
		mismatch = fmt.Sprintf("exit country %s, expected %s", info.CountryCode, strings.ToUpper(exp.Country))
	case exp.ASN != "" && info.ASN != "" && !strings.EqualFold(info.ASN, exp.ASN):
		mismatch = fmt.Sprintf("exit ASN %s, expected %s", info.ASN, exp.ASN)
	}
	switch {
	case mismatch != "" && !state.geoMismatchActive:
		state.geoMismatchActive = true
		o.emitRuntimeAlert(events.ConfigFinding{
			Level:      1,
			Field:      "egress.geo_mismatch",
			Message:    fmt.Sprintf("profile %q: %s — expected exit geo not observed", profile, mismatch),
			Suggestion: "the underlay for this profile may be down or routing is wrong; verify the exit path",
		})
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("egress geo mismatch for profile %q: %s", profile, mismatch))
	case mismatch == "" && state.geoMismatchActive:
		state.geoMismatchActive = false
		o.emitRuntimeAlert(events.ConfigFinding{Level: 0, Field: "egress.geo_mismatch", Message: "egress geo matches expectation"})
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			"egress geo matches expectation for profile "+profile)
	}
}
