package orchestrator

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// switchHarness runs an orchestrator whose activator factory refuses to build
// the clients named in refuse, and records every factory call, every bus
// event kind and every log line, so a test can assert on the running set and
// on what was reported.
type switchHarness struct {
	mu       sync.Mutex
	built    map[string]int
	mocks    map[string]*mockActivator
	logs     []string
	switched []string // ProfileSwitched.Profile in arrival order
	o        *Orchestrator
	cmds     *events.Commands
}

func newSwitchHarness(t *testing.T, cfg *config.Config, refuse map[string]bool) *switchHarness {
	t.Helper()
	h := &switchHarness{built: map[string]int{}, mocks: map[string]*mockActivator{}}
	bus := events.NewBus()
	stopDrain := make(chan struct{})
	go func() {
		for {
			select {
			case <-stopDrain:
				return
			case e := <-bus.Events:
				if e.Kind == events.ProfileSwitched {
					h.mu.Lock()
					h.switched = append(h.switched, e.Profile)
					h.mu.Unlock()
				}
			case l := <-bus.Logs:
				h.mu.Lock()
				h.logs = append(h.logs, l.Msg)
				h.mu.Unlock()
			}
		}
	}()
	h.cmds = events.NewCommands()
	h.o = New(cfg, bus, h.cmds, zerolog.Nop())
	h.o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		h.built[name]++
		if refuse[name] {
			return nil, errors.New("refused by test")
		}
		m := newMockActivator(name, nil, nil)
		h.mocks[name] = m
		return m, nil
	}
	sb := newMockActivator("sing-box", nil, nil)
	h.o.singBoxFactory = func() activator.Activator { return sb }

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.o.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		close(stopDrain)
	})
	return h
}

func (h *switchHarness) waitBuilt(t *testing.T, name string, n int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		got := h.built[name]
		h.mu.Unlock()
		if got >= n {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("activator %q was not built %d time(s) within timeout", name, n)
}

func (h *switchHarness) waitLog(t *testing.T, substr string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		for _, l := range h.logs {
			if strings.Contains(l, substr) {
				h.mu.Unlock()
				return
			}
		}
		h.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("log line containing %q not observed within timeout", substr)
}

func (h *switchHarness) waitSwitched(t *testing.T, profile string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		for _, p := range h.switched {
			if p == profile {
				h.mu.Unlock()
				return
			}
		}
		h.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("ProfileSwitched(%q) not observed within timeout", profile)
}

func (h *switchHarness) switchedCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.switched)
}

func (h *switchHarness) stopped(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	m, ok := h.mocks[name]
	return ok && m.stopped.Load()
}

func rollbackConfig() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{Path: "ignored", Config: "ignored"},
		Clients: map[string]config.ClientSpec{
			"a": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10001},
			"b": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10002},
			"c": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10003},
			"d": {RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10004},
		},
		Profiles: map[string][]string{
			"old": {"a", "b"},
			"bad": {"b", "c"},
			"alt": {"b", "d"},
		},
		DefaultProfile: "old",
		Supervisor: config.Supervisor{
			ShutdownTimeout: time.Second,
			MaxRestarts:     5,
			RestartWindow:   time.Minute,
		},
	}
}

// A switch whose new client cannot be built must leave the old profile
// running exactly as it was: nothing stopped, no ProfileSwitched, and the
// orchestrator's client list still intact for the next switch. Before the
// build-before-stop ordering the removed client was already Stop'd by the
// time the error surfaced, and the old (now stale) list was kept.
func TestSwitchProfile_BuildFailureLeavesOldProfileRunning(t *testing.T) {
	h := newSwitchHarness(t, rollbackConfig(), map[string]bool{"c": true})
	h.waitBuilt(t, "a", 1)
	h.waitBuilt(t, "b", 1)

	h.cmds.In <- events.CmdSwitchProfile{Name: "bad"}
	h.waitLog(t, `switch profile to "bad" failed`)

	if h.stopped("a") {
		t.Fatal("client 'a' was stopped although the switch failed before anything could start")
	}
	if h.stopped("b") {
		t.Fatal("client 'b' (in both profiles) must never be touched")
	}
	if n := h.switchedCount(); n != 0 {
		t.Fatalf("ProfileSwitched emitted %d time(s) for a failed switch, want 0", n)
	}

	// The running set survived intact: a later switch still stops 'a' and
	// starts 'd' — proof the orchestrator kept supervising the old profile
	// rather than a list with holes in it.
	h.cmds.In <- events.CmdSwitchProfile{Name: "alt"}
	h.waitSwitched(t, "alt")
	h.waitBuilt(t, "d", 1)
	if !h.stopped("a") {
		t.Fatal("client 'a' should be stopped once a switch away from 'old' succeeds")
	}
	if h.stopped("b") {
		t.Fatal("client 'b' must survive the successful switch too")
	}
	if h.stopped("d") {
		t.Fatal("client 'd' was just started and must not be stopped")
	}
}

// A CmdReloadProfile that cannot be applied must not leave the orchestrator
// on the new snapshot: sing-box still runs the effective config rendered from
// the previous one, and every loop must keep reading that.
func TestReloadProfile_FailureRestoresPreviousSnapshot(t *testing.T) {
	h := newSwitchHarness(t, testConfig([]string{"a"}), map[string]bool{"c": true})
	h.waitBuilt(t, "a", 1)
	before := h.o.Config()

	next := before.Clone()
	next.Clients["c"] = config.ClientSpec{RunBy: config.RunByUser, Type: config.TypeProxy, Port: 10009}
	next.Profiles["p"] = []string{"a", "c"}
	h.cmds.In <- events.CmdReloadProfile{Config: next}
	h.waitLog(t, `reload profile "p" failed`)

	if got := h.o.Config(); got != before {
		t.Fatalf("snapshot after a failed reload = %p, want the previous snapshot %p", got, before)
	}
	if h.stopped("a") {
		t.Fatal("client 'a' must keep running after a failed reload")
	}
	if n := h.switchedCount(); n != 0 {
		t.Fatalf("ProfileSwitched emitted %d time(s) for a failed reload, want 0", n)
	}
}
