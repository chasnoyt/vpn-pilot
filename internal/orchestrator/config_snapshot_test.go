package orchestrator

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// snapshotFixture builds a config whose invariant a torn read would break:
// every member of the active profile has a client spec, and the profile name
// encodes the generation so a reader can tell which snapshot it holds.
func snapshotFixture(gen int) *config.Config {
	cfg := &config.Config{
		DefaultProfile: "p",
		Clients:        map[string]config.ClientSpec{},
		Profiles:       map[string][]string{},
	}
	members := make([]string, 0, gen%5+1)
	for i := 0; i <= gen%5; i++ {
		name := fmt.Sprintf("c%d-%d", gen, i)
		cfg.Clients[name] = config.ClientSpec{Type: config.TypeProxy, Kind: "karing", Port: 3000 + i}
		members = append(members, name)
	}
	cfg.Profiles["p"] = members
	return cfg
}

// The B119 contract in one test: a writer keeps publishing whole snapshots
// while readers on other goroutines take one snapshot per unit of work.
// Without -race (AGENTS.md) the proof is the invariant: a reader that took a
// snapshot must find every profile member in that same snapshot's client map.
// Under the old shared-pointer design the writer's in-place edits (map wipe,
// then refill) were visible mid-edit and this failed within milliseconds.
func TestPublishConfig_ReadersNeverSeeATornSnapshot(t *testing.T) {
	o := New(snapshotFixture(0), events.NewBus(), events.NewCommands(), zerolog.Nop())

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var violations []string

	for r := 0; r < 4; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				cfg := o.cfg() // exactly what every orchestrator loop does
				for _, name := range cfg.Profiles[cfg.DefaultProfile] {
					if _, ok := cfg.Clients[name]; !ok {
						mu.Lock()
						violations = append(violations, name)
						mu.Unlock()
					}
				}
			}
		}()
	}

	// Writer: mimic the TUI — edit a private working copy in place (the very
	// pattern that used to race), then publish a Clone.
	working := snapshotFixture(0)
	deadline := time.Now().Add(300 * time.Millisecond)
	for gen := 1; time.Now().Before(deadline); gen++ {
		next := snapshotFixture(gen)
		for k := range working.Clients { // in-place churn on the working copy
			delete(working.Clients, k)
		}
		working.Profiles["p"] = working.Profiles["p"][:0]
		for k, v := range next.Clients {
			working.Clients[k] = v
		}
		working.Profiles["p"] = append(working.Profiles["p"], next.Profiles["p"]...)
		o.PublishConfig(working.Clone())
	}
	close(stop)
	wg.Wait()

	if len(violations) != 0 {
		t.Fatalf("%d torn reads, e.g. profile member %q missing from its own snapshot", len(violations), violations[0])
	}
}

func TestPublishConfig_NilKeepsCurrentSnapshot(t *testing.T) {
	first := snapshotFixture(1)
	o := New(first, events.NewBus(), events.NewCommands(), zerolog.Nop())
	o.PublishConfig(nil)
	if o.Config() != first {
		t.Fatal("nil publish must not replace the snapshot")
	}
	second := snapshotFixture(2)
	o.PublishConfig(second)
	if o.Config() != second || o.cfg() != second {
		t.Fatal("publish must swap the snapshot for readers and for the exported accessor")
	}
}

// An Orchestrator literal without a config (older tests) must not panic on
// the accessor and must accept a late publish.
func TestConfigSnapshot_LiteralWithoutConfig(t *testing.T) {
	o := &Orchestrator{}
	if o.cfg() != nil {
		t.Fatal("no config published: cfg() must be nil")
	}
	late := snapshotFixture(3)
	o.PublishConfig(late)
	if o.cfg() != late {
		t.Fatal("late publish must be visible")
	}
}
