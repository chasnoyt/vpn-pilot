package orchestrator

import (
	"context"
	"sync"
	"testing"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// A reload renders sing-box from the new client settings. An activator left on
// the old ones watches a port nobody uses any more, reads the client as down and,
// with fail-closed routing, cuts traffic that would work.
func TestReloadRebuildsTheClientWhoseSurfaceChanged(t *testing.T) {
	base := config.ClientSpec{
		RunBy: config.RunByCLI, Type: config.TypeTunnel, Adapter: "Corp TAP",
		CLI: "connect.exe", ConnectArgs: []string{"up"}, Color: "blue",
	}
	for name, tc := range map[string]struct {
		change  func(*config.ClientSpec)
		rebuilt bool
	}{
		"nothing":      {func(*config.ClientSpec) {}, false},
		"adapter":      {func(s *config.ClientSpec) { s.Adapter = "Corp TAP 2" }, true},
		"adapter flag": {func(s *config.ClientSpec) { s.AdapterWatcher = true }, true},
		"type and port": {func(s *config.ClientSpec) {
			s.Type, s.Adapter, s.Port = config.TypeProxy, "", 1080
		}, true},
		"run_by": {func(s *config.ClientSpec) { s.RunBy = config.RunByUser }, true},
		// The live session is worth more than new arguments for the next one.
		"connect args": {func(s *config.ClientSpec) { s.ConnectArgs = []string{"up", "-v"} }, false},
		"looks":        {func(s *config.ClientSpec) { s.Color, s.Hint = "red", "start it" }, false},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := &config.Config{
				Clients:  map[string]config.ClientSpec{"corp": base, "other": base},
				Profiles: map[string][]string{"p": {"other", "corp"}},
			}
			o := New(cfg, events.NewBus(), events.NewCommands(), zerolog.Nop())
			built := map[string][]*mockActivator{}
			o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
				var mu sync.Mutex
				a := newMockActivator(name, nil, &mu)
				built[name] = append(built[name], a)
				return a, nil
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			clients, err := o.startClientsForProfile(ctx, "p")
			if err != nil {
				t.Fatal(err)
			}

			next := cfg.Clone()
			spec := next.Clients["corp"]
			tc.change(&spec)
			next.Clients["corp"] = spec
			o.PublishConfig(next)
			clients, err = o.switchProfile(ctx, clients, "p", make(chan degradation, 1))
			if err != nil {
				t.Fatal(err)
			}

			if got := len(built["corp"]) == 2; got != tc.rebuilt {
				t.Fatalf("built %d times, want rebuilt = %v", len(built["corp"]), tc.rebuilt)
			}
			if got := built["corp"][0].stopped.Load(); got != tc.rebuilt {
				t.Errorf("old activator stopped = %v, want %v", got, tc.rebuilt)
			}
			if len(built["other"]) != 1 || built["other"][0].stopped.Load() {
				t.Error("the client that did not change was disturbed")
			}
			if len(clients) != 2 || clients[1].name != "corp" || clients[1].a != built["corp"][len(built["corp"])-1] {
				t.Errorf("the supervised set is not the running one: %+v", clients)
			}
			// The next reload compares with what runs now, not with the first spec.
			if _, err = o.switchProfile(ctx, clients, "p", make(chan degradation, 1)); err != nil {
				t.Fatal(err)
			}
			if n := len(built["corp"]); (n == 2) != tc.rebuilt {
				t.Errorf("a second reload without a change built the client again (%d)", n)
			}
		})
	}
}
