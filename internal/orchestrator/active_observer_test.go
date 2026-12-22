package orchestrator

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// B147: every applied switch and reload is reported to the active observer
// with the snapshot and profile now in effect — the hook the host guards
// rebind on. A failed switch is not reported.
func TestActiveObserverHearsAppliedSwitchesAndReloads(t *testing.T) {
	cfg := rollbackConfig()
	bus := events.NewBus()
	go func() {
		for {
			select {
			case <-bus.Events:
			case <-bus.Logs:
			}
		}
	}()
	cmds := events.NewCommands()
	o := New(cfg, bus, cmds, zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		if name == "c" {
			return nil, errors.New("refused by test")
		}
		return newMockActivator(name, nil, nil), nil
	}
	sb := newMockActivator("sing-box", nil, nil)
	o.singBoxFactory = func() activator.Activator { return sb }

	type seen struct {
		profile string
		cfg     *config.Config
	}
	heard := make(chan seen, 8)
	o.SetActiveObserver(func(c *config.Config, p string) { heard <- seen{p, c} })

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()
	defer func() { cancel(); <-done }()

	next := func() seen {
		t.Helper()
		select {
		case s := <-heard:
			return s
		case <-time.After(2 * time.Second):
			t.Fatal("observer not called within timeout")
			return seen{}
		}
	}

	cmds.In <- events.CmdSwitchProfile{Name: "bad"} // build of "c" fails: not applied
	cmds.In <- events.CmdSwitchProfile{Name: "alt"}
	if s := next(); s.profile != "alt" || s.cfg != o.Config() {
		t.Fatalf("after switch: observer got %q / %p, want alt / the published snapshot", s.profile, s.cfg)
	}

	reload := o.Config().Clone()
	reload.Profiles["alt"] = []string{"b", "d", "a"}
	cmds.In <- events.CmdReloadProfile{Config: reload}
	if s := next(); s.profile != "alt" || len(s.cfg.Profiles["alt"]) != 3 {
		t.Fatalf("after reload: observer got %q with members %v, want alt with the reloaded members", s.profile, s.cfg.Profiles["alt"])
	}
}
