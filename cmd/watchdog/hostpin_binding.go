package main

import (
	"context"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/hostpin"
)

// hostpinGuard is the part of hostpin.Guard the binding drives.
type hostpinGuard interface {
	Acquire(ctx context.Context, s hostpin.Settings)
	Watch(ctx context.Context, s hostpin.Settings)
}

// hostpinBinding (B266) keeps the host fallback on the config the orchestrator
// runs. derive always yields one element, so the startup pass also runs for a
// config without host_fallback: that is how a block left in the hosts file by
// an earlier config or a crash gets removed.
func hostpinBinding(g hostpinGuard, tunCIDR string) *binding[hostpin.Settings] {
	return &binding[hostpin.Settings]{
		name: "hostpin",
		derive: func(cfg *config.Config, _ string) []hostpin.Settings {
			return []hostpin.Settings{hostpin.SettingsForConfig(cfg, tunCIDR)}
		},
		acquire: func(ctx context.Context, next, _ []hostpin.Settings) {
			if len(next) > 0 {
				g.Acquire(ctx, next[0])
			}
		},
		watch: func(ctx context.Context, set []hostpin.Settings) { g.Watch(ctx, set[0]) },
	}
}
