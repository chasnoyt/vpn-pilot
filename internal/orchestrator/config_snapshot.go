package orchestrator

import (
	"sync/atomic"

	"singbox-watchdog/internal/config"
)

// Config ownership (B119).
//
// The orchestrator never shares a mutable *config.Config with anyone. What it
// runs on is a published snapshot: an immutable *config.Config held behind an
// atomic pointer, read by every orchestrator goroutine (main command loop,
// ownership monitor, arbitration, egress loops, fail-closed guard, dynamic
// bypass, TUN-plane watch, doctor closures) through cfg(). A snapshot is
// replaced wholesale — never edited in place — when the TUI hands over a new
// validated, saved config via CmdReloadProfile.Config, itself a config.Clone
// of the TUI's own working copy. Two readers on two ticks may therefore see
// two different snapshots, but no reader ever sees a half-edited one, and a
// wizard edit that is cancelled or still in flight is invisible here.
//
// The rule for orchestrator code: take `cfg := o.cfg()` ONCE per unit of work
// that reads several fields (a profile switch, a monitor tick, a render), so
// the fields agree with each other; never store the pointer beyond that unit.
type configSnapshot struct {
	p atomic.Pointer[config.Config]
}

func newConfigSnapshot(cfg *config.Config) *configSnapshot {
	s := &configSnapshot{}
	s.p.Store(cfg)
	return s
}

// cfg returns the current published snapshot. nil only for an Orchestrator
// built without a config (test literals that never touch it).
func (o *Orchestrator) cfg() *config.Config {
	if o.cfgPtr == nil {
		return nil
	}
	return o.cfgPtr.p.Load()
}

// Config is the exported view of the same snapshot for main-package wiring
// (doctor closures run against what the orchestrator actually runs on, not
// against a pointer the TUI may be editing).
func (o *Orchestrator) Config() *config.Config {
	return o.cfg()
}

// PublishConfig atomically replaces the running snapshot. The caller hands
// over ownership: the pointer must not be mutated afterwards (pass a
// config.Clone when the source keeps editing). nil is ignored so an older
// CmdReloadProfile without a payload keeps today's behaviour — re-diff the
// current snapshot.
func (o *Orchestrator) PublishConfig(cfg *config.Config) {
	if cfg == nil {
		return
	}
	if o.cfgPtr == nil {
		o.cfgPtr = newConfigSnapshot(cfg)
		return
	}
	o.cfgPtr.p.Store(cfg)
}
