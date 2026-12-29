package orchestrator

import (
	"bytes"
	"context"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/sbgen"
)

// gatedSelectorClient holds one read of a matching selector until the test
// releases it: a guard loop caught in a slow clash_api call while the main
// loop keeps applying profile switches.
type gatedSelectorClient struct {
	*perTagSelectorClient
	tagPrefix string
	armed     atomic.Bool
	reads     atomic.Int64 // reads of a matching tag that returned
	entered   chan struct{}
	release   chan struct{}
	openOnce  sync.Once
}

func newGatedSelectorClient(tagPrefix string, initial map[string]string) *gatedSelectorClient {
	return &gatedSelectorClient{
		perTagSelectorClient: newPerTagSelectorClient(initial),
		tagPrefix:            tagPrefix,
		entered:              make(chan struct{}),
		release:              make(chan struct{}),
	}
}

func (g *gatedSelectorClient) SelectorNow(ctx context.Context, tag string) (string, error) {
	if !strings.HasPrefix(tag, g.tagPrefix) {
		return g.perTagSelectorClient.SelectorNow(ctx, tag)
	}
	if g.armed.CompareAndSwap(true, false) {
		close(g.entered)
		<-g.release
	}
	defer g.reads.Add(1)
	return g.perTagSelectorClient.SelectorNow(ctx, tag)
}

// open lets the held read return. Deferred too: a test that fails earlier must
// not leave shutdown waiting for the held guard.
func (g *gatedSelectorClient) open() { g.openOnce.Do(func() { close(g.release) }) }

// holdGuard blocks the guard in its next read and returns once it is in there.
func (g *gatedSelectorClient) holdGuard(t *testing.T) {
	t.Helper()
	g.armed.Store(true)
	select {
	case <-g.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the guard loop never read its selector")
	}
}

func compressGuardIntervals(t *testing.T) {
	t.Helper()
	egress, failClosed := egressSelectorGuardInterval, failClosedGuardInterval
	egressSelectorGuardInterval, failClosedGuardInterval = 20*time.Millisecond, 20*time.Millisecond
	t.Cleanup(func() { egressSelectorGuardInterval, failClosedGuardInterval = egress, failClosed })
}

// applyAll sends the commands and waits until the main loop has applied each.
func applyAll(t *testing.T, cmds *events.Commands, switched chan events.Event, steps []events.Command) (last string) {
	t.Helper()
	for i, c := range steps {
		cmds.In <- c
		select {
		case ev := <-switched:
			last = ev.Profile
		case <-time.After(2 * time.Second):
			t.Fatalf("step %d (%T) was not applied", i, c)
		}
	}
	return last
}

// push must leave exactly the newest profile pending, whatever was there, and
// skip loops that are not running.
func TestProfileFeeds_PushKeepsTheNewest(t *testing.T) {
	idle, busy := newProfileUpdates(), newProfileUpdates()
	busy.push("old")
	feeds := profileFeeds{idle, nil, busy}
	feeds.push("mid")
	feeds.push("new")
	for name, u := range map[string]profileUpdates{"idle": idle, "busy": busy} {
		if got := <-u; got != "new" {
			t.Errorf("%s loop would read %q, want new", name, got)
		}
		select {
		case extra := <-u:
			t.Errorf("%s loop has a second pending profile %q", name, extra)
		default:
		}
	}
}

// A guard loop busy for longer than two profile changes must end on the last
// one. The feed used to drop the NEW profile when an older one was still
// pending, so the egress selector guard kept re-asserting the exit of a
// profile the user had already left — every tick, until the next switch.
func TestRun_BusyEgressGuardFollowsTheLastProfile(t *testing.T) {
	compressGuardIntervals(t)
	toP2, toP := events.CmdSwitchProfile{Name: "p2"}, events.CmdSwitchProfile{Name: "p"}
	for _, tc := range []struct {
		name  string
		steps func(cfg *config.Config) []events.Command
	}{
		{"two switches", func(*config.Config) []events.Command {
			return []events.Command{toP2, toP}
		}},
		{"switch, reload, switch", func(cfg *config.Config) []events.Command {
			return []events.Command{toP2, events.CmdReloadProfile{Config: cfg.Clone()}, toP}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := hotAutoCfg(t, t.TempDir())
			clash := newGatedSelectorClient(sbgen.EgressSelectorTag, map[string]string{sbgen.EgressSelectorTag: "ovpn"})
			cmds, _, switched, shutdown := runHotOrchestratorWith(t, cfg, clash, func(name string) activator.Activator {
				return newMockActivator(name, nil, nil)
			})
			defer shutdown()
			defer clash.open()

			clash.holdGuard(t)
			if last := applyAll(t, cmds, switched, tc.steps(cfg)); last != "p" {
				t.Fatalf("active profile = %q, want p", last)
			}
			seen := clash.reads.Load()
			clash.open()
			// The held read, the pending update and one more tick.
			for deadline := time.Now().Add(2 * time.Second); clash.reads.Load() < seen+3; time.Sleep(5 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatal("the guard loop stopped reading its selector")
				}
			}
			if got := clash.member(sbgen.EgressSelectorTag); got != "ovpn" {
				t.Fatalf("profile p is active, but the guard left the egress selector on %q, want ovpn", got)
			}
		})
	}
}

// Same loss in the fail-closed guard: on a stale profile it watches the wrong
// client as the default egress, so the routing-layer reject never arms when
// the real one goes down.
func TestRun_BusyFailClosedGuardFollowsTheLastProfile(t *testing.T) {
	compressGuardIntervals(t)
	cfg := hotAutoCfg(t, t.TempDir())
	cfg.Routing.OnClientDown = config.OnClientDownBlock
	acts := map[string]*stateActivator{
		"ovpn":   {st: activator.StateUp},
		"karing": {st: activator.StateUp},
	}
	clash := newGatedSelectorClient(sbgen.FailClosedSelectorPrefix, map[string]string{
		sbgen.FailClosedSelectorTag("ovpn"):   "ovpn",
		sbgen.FailClosedSelectorTag("karing"): "karing",
	})
	cmds, _, switched, shutdown := runHotOrchestratorWith(t, cfg, clash, func(name string) activator.Activator {
		return acts[name]
	})
	defer shutdown()
	defer clash.open()

	clash.holdGuard(t)
	applyAll(t, cmds, switched, []events.Command{
		events.CmdSwitchProfile{Name: "p2"}, events.CmdSwitchProfile{Name: "p"},
	})
	acts["ovpn"].set(activator.StateDown)
	clash.open()

	path := sbgen.FailClosedRuleSetPath(cfg)
	for deadline := time.Now().Add(2 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if got, err := os.ReadFile(path); err == nil && bytes.Equal(got, sbgen.FailClosedRuleSetArmed) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("profile p's default egress (ovpn) is down, but the drop rule-set never armed")
		}
	}
}
