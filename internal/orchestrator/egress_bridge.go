package orchestrator

import (
	"context"
	"fmt"
	"time"

	"singbox-watchdog/internal/egressbridge"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

// Egress bridge supervision (B120.a). The bridge is the consumers' actual path
// to the internet (18080 → sing-box http inbound → underlay), so "log an ERROR
// and never try again" turned one transient bind conflict into a dead egress
// until the next watchdog restart. The supervisor retries with capped backoff,
// raises a RuntimeAlert while the listener is down, and clears it the moment a
// rebind succeeds. Alert-only beyond its own listener: it never touches the
// process holding the port and never restarts sing-box.

// Package vars so tests compress the cadence.
var (
	egressBridgeRetryBase = 5 * time.Second
	egressBridgeRetryCap  = time.Minute
)

// egressBridgeAlertField keys the attention-queue upsert. Distinct from
// egressbridge.FailClosedField on purpose: fail-closed means the listener is
// fine and upstream refuses; this means there is no listener at all. The UI
// picks the CTA by Field (ui-attention.md) — mirrored by
// ui.runtimeAlertIsEgressBridgeListener.
const egressBridgeAlertField = "runtime.egress_bridge.listener"

// startEgressBridge launches the supervised watchdog-native HTTP-CONNECT proxy
// front (B111) when egress_bridge is enabled in config. The listener runs
// under the run context, so it lives and dies with the watchdog (not with
// sing-box): a short sing-box restart is ridden out by the bridge's
// readiness-hold-through. No-op when disabled. Never blocks Run.
func (o *Orchestrator) startEgressBridge(ctx context.Context) {
	if o.cfg() == nil || !o.cfg().EgressBridge.IsEnabled() {
		return
	}
	eb := o.cfg().EgressBridge
	primary := egressbridge.Options{
		Listen:      eb.Listen,
		Upstream:    eb.Upstream,
		Fallback:    eb.Fallback,
		HoldTimeout: eb.HoldTimeout,
		// Peer scope travels with the options so both fronts enforce it; config
		// load has already refused a non-loopback listen without one (B120.b).
		AllowFrom: eb.AllowFrom,
	}
	go o.superviseEgressBridge(ctx, primary)

	// Standby front: the same proxy on an address another process normally
	// owns, served only while that process is not listening. Its loop is NOT
	// the supervised one above — failing to bind is the healthy steady state
	// here, so it must stay silent and retry on a fixed fast cadence instead of
	// raising an alert and backing off.
	if sb := eb.Standby; sb.IsEnabled() {
		standby := primary
		standby.Listen = sb.Listen
		go egressbridge.RunStandby(ctx, egressbridge.StandbyOptions{
			Options:       standby,
			OwnerBeacon:   sb.OwnerBeacon,
			ProbeInterval: sb.ProbeInterval,
			HandbackAfter: sb.HandbackAfter,
		}, o.log, o.bus)
	}
}

// superviseEgressBridge is the retry loop: bind → clear alert → serve; on any
// failure raise the alert once per outage episode and retry after a backoff
// that doubles up to the cap. The backoff resets only on a successful bind, so
// a port held for an hour is probed once a minute, not hammered.
func (o *Orchestrator) superviseEgressBridge(ctx context.Context, opts egressbridge.Options) {
	backoff := egressBridgeRetryBase
	raised := false
	for {
		ln, err := egressbridge.Listen(opts)
		if err == nil {
			if raised {
				raised = false
				o.emitEgressBridgeClear(opts.Listen)
			}
			backoff = egressBridgeRetryBase
			err = egressbridge.Serve(ctx, ln, opts, o.log, o.bus)
		}
		if ctx.Err() != nil {
			return
		}
		if !raised {
			raised = true
			o.emitEgressBridgeDown(opts.Listen, err)
		}
		if !sleepCtx(ctx, backoff) {
			return
		}
		if backoff *= 2; backoff > egressBridgeRetryCap {
			backoff = egressBridgeRetryCap
		}
	}
}

func (o *Orchestrator) emitEgressBridgeDown(listen string, err error) {
	f := events.ConfigFinding{
		Level: events.SevError,
		Field: egressBridgeAlertField,
		Message: fmt.Sprintf(
			"egress bridge %s is not listening: %v — consumers pointed at the bridge have no egress until it rebinds",
			listen, err),
		Suggestion: fmt.Sprintf(
			"free port %s (stop the process holding it) — the supervisor rebinds automatically, retrying up to every %s",
			listen, egressBridgeRetryCap),
	}
	o.emitRuntimeAlert(f)
	logger.ForwardRuntimeAlert(o.log, o.bus, f)
}

func (o *Orchestrator) emitEgressBridgeClear(listen string) {
	f := events.ConfigFinding{
		Level:      events.SevInfo,
		Field:      egressBridgeAlertField,
		Message:    fmt.Sprintf("egress bridge %s is listening again", listen),
		Suggestion: "no action needed",
	}
	o.emitRuntimeAlert(f)
	logger.ForwardRuntimeAlert(o.log, o.bus, f)
}
