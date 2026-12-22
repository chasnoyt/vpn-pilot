package orchestrator

import (
	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/process"
)

type singBoxHolder struct{ a activator.Activator }

// tunUpFn is the TUN readiness probe (net.Interfaces, no PowerShell); a seam
// for tests.
var tunUpFn = process.AdapterOperationallyUp

// RoutingReady implements activator.RoutingGate: true once the sing-box
// activator startSingBox last started is Up and — in auto mode, where the
// interface name is known — its TUN is operationally up. The activator alone
// is not enough: without a watcher it reports Up 500 ms after Run begins,
// before PreStart (TUN cleanup) has even let the process start; 2026-10-02
// 19:05:25 the gate opened 16 s before "sing-box running" and the TUN came up
// later still. Before the first start, during a restart's stop/start gap and
// in ConfigError it is false, and run_by=cli clients hold their connect
// attempts (bounded) until it turns true.
func (o *Orchestrator) RoutingReady() bool {
	h := o.singboxCur.Load()
	if h == nil || h.a.Observe() != activator.StateUp {
		return false
	}
	cfg := o.cfg()
	if cfg == nil || cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto || cfg.SingBox.TUNInterface == "" {
		return true
	}
	return tunUpFn(cfg.SingBox.TUNInterface)
}
