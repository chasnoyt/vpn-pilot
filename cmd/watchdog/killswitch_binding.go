package main

import (
	"context"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/killswitch"
)

// killswitchApplier is the part of killswitch.Guard the binding drives.
type killswitchApplier interface {
	Apply(ctx context.Context, s killswitch.Settings)
}

// killswitchBinding (B264) keeps the firewall rule on the config the
// orchestrator runs. derive always yields one element, so the startup pass
// also runs for a config that marks nothing: that is how a rule left by an
// earlier config gets removed. No watch loop — the rule is persistent; it is
// rewritten on start and on every applied switch whose networks changed.
func killswitchBinding(g killswitchApplier, tunCIDR string, logf killswitch.LogFn) *binding[killswitch.Settings] {
	return &binding[killswitch.Settings]{
		name: "killswitch",
		derive: func(cfg *config.Config, _ string) []killswitch.Settings {
			s, err := killswitch.SettingsForConfig(cfg, tunCIDR)
			if err != nil {
				// s keeps its networks with no local range: Apply then
				// leaves the existing rule untouched and logs why.
				logf(killswitch.LevelError, err.Error())
			}
			return []killswitch.Settings{s}
		},
		// No custom equal: one element whose fields print deterministically
		// (sorted endpoints), so the binder's default set key compares it.
		acquire: func(ctx context.Context, next, _ []killswitch.Settings) {
			if len(next) > 0 {
				g.Apply(ctx, next[0])
			}
		},
	}
}
