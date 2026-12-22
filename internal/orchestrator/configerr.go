package orchestrator

import (
	"context"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/events"
)

// configErrorActivator stands in for the sing-box activator when auto-config
// generation fails. It implements activator.Activator with no-op lifecycle —
// no process is started, Stop just closes the degraded channel — but Observe
// reports StateConfigError so the TUI renders the red row + suggestion.
//
// Recovery is owned by the orchestrator's sing-box lifecycle helper: any path
// that rebuilds sing-box (restart, profile reload, profile switch) tries to
// regenerate config again and swaps this placeholder out on success.
type configErrorActivator struct {
	msg string
	deg chan struct{}
}

func newConfigErrorActivator(msg string) *configErrorActivator {
	return &configErrorActivator{
		msg: msg,
		deg: make(chan struct{}),
	}
}

func (c *configErrorActivator) Name() string             { return "sing-box" }
func (c *configErrorActivator) Observe() activator.State { return activator.StateConfigError }
func (c *configErrorActivator) Hint() string             { return "Open wizard [w] to fix the config." }
func (c *configErrorActivator) Restart()                 {} // lifecycle helper handles recovery

func (c *configErrorActivator) Start(_ context.Context, _ zerolog.Logger, _ *events.Bus) (<-chan struct{}, error) {
	return c.deg, nil
}

func (c *configErrorActivator) Stop(_ context.Context) error {
	defer func() { _ = recover() }() // double-Stop safety
	close(c.deg)
	return nil
}
