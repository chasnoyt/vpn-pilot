package main

import (
	"context"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/leakwatch"
	"singbox-watchdog/internal/proxyguard"
)

// B147: the host-level guards (wintunguard, proxyguard, dnscleanup,
// nrptguard, tunnelhealth, proxyhealth, leakwatch) are started here, outside the
// orchestrator, and used to derive their sets ONCE from the startup config
// and profile. A profile switch or a client added through the wizard
// (CmdReloadProfile) reached every orchestrator loop but none of them: the
// new client's TUN was not held down, its domains were not bypassed, its
// adapter was not health-watched — until the watchdog restarted.
//
// guardBinder keeps them on the configuration the orchestrator actually
// runs. The orchestrator reports each applied switch/reload (see
// Orchestrator.SetActiveObserver); for every guard whose derived set changed
// the binder stops its watch loop, lets the guard acquire the new set (and,
// for wintunguard, release what the old profile needed), and restarts the
// loop on the new set. Guards whose set did not change are left alone.

// binding is one guard's derive / acquire / watch triple over sets of T.
type binding[T any] struct {
	name string
	// derive computes the guard's set for a snapshot and active profile.
	derive func(cfg *config.Config, profile string) []T
	// equal optionally compares structured settings whose fields need exact
	// equality. The default compares unordered sets by their formatted values.
	equal func(next, prev []T) bool
	// acquire applies a changed set: prev is nil on the initial acquisition.
	// Optional (tunnelhealth/proxyhealth only watch).
	acquire func(ctx context.Context, next, prev []T)
	// watch is the guard's blocking loop over a set. Optional.
	watch func(ctx context.Context, set []T)

	cur     []T
	curKey  string
	primed  bool
	running bool
	cancel  context.CancelFunc
	done    chan struct{}
}

// setKey is an order-independent identity of a set: several derivers range
// over maps, so the same set can come back in a different order.
func setKey[T any](set []T) string {
	parts := make([]string, len(set))
	for i, v := range set {
		parts[i] = fmt.Sprintf("%+v", v)
	}
	sort.Strings(parts)
	return strings.Join(parts, "\x00")
}

func (b *binding[T]) prime(ctx context.Context, cfg *config.Config, profile string) {
	b.cur = b.derive(cfg, profile)
	b.curKey = setKey(b.cur)
	b.primed = true
	if b.acquire != nil && len(b.cur) > 0 {
		b.acquire(ctx, b.cur, nil)
	}
}

func (b *binding[T]) start(ctx context.Context) {
	b.stop()
	if b.watch == nil || len(b.cur) == 0 {
		return
	}
	loopCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	set := append([]T(nil), b.cur...)
	b.cancel, b.done, b.running = cancel, done, true
	go func() {
		defer close(done)
		b.watch(loopCtx, set)
	}()
}

func (b *binding[T]) stop() {
	if !b.running {
		return
	}
	b.cancel()
	<-b.done
	b.running = false
}

// rebind moves the guard to the set derived from cfg/profile; it reports
// whether anything changed.
func (b *binding[T]) rebind(ctx context.Context, cfg *config.Config, profile string) (bool, int) {
	next := b.derive(cfg, profile)
	key := setKey(next)
	unchanged := key == b.curKey
	if b.equal != nil {
		unchanged = b.equal(next, b.cur)
	}
	if b.primed && unchanged {
		return false, len(next)
	}
	b.stop()
	prev := b.cur
	if b.acquire != nil && (len(next) > 0 || len(prev) > 0) {
		b.acquire(ctx, next, prev)
	}
	b.cur, b.curKey, b.primed = next, key, true
	b.start(ctx)
	return true, len(next)
}

func (b *binding[T]) label() string { return b.name }

type proxyGuardSettings struct {
	entries  []string
	redirect bool
	address  string
}

type proxyGuardWatch interface {
	SetPilotProxy(string)
	Acquire(context.Context, []string)
	WatchRuntime(context.Context, []string)
}

func proxyGuardBinding(g proxyGuardWatch, logf proxyguard.LogFn) *binding[proxyGuardSettings] {
	return &binding[proxyGuardSettings]{
		name: "proxyguard",
		derive: func(cfg *config.Config, profile string) []proxyGuardSettings {
			settings := proxyGuardSettings{entries: proxyguard.EntriesForConfig(cfg, profile)}
			if cfg != nil && cfg.LeakWatch.RedirectSystemProxyEnabled() {
				settings.redirect = true
				settings.address = leakwatch.PilotProxyAddress(cfg)
			}
			if len(settings.entries) == 0 && !settings.redirect {
				return nil
			}
			return []proxyGuardSettings{settings}
		},
		equal: func(next, prev []proxyGuardSettings) bool { return reflect.DeepEqual(next, prev) },
		acquire: func(ctx context.Context, next, prev []proxyGuardSettings) {
			if len(next) == 0 {
				g.SetPilotProxy("")
				return
			}
			settings := next[0]
			g.SetPilotProxy(settings.address)
			if settings.redirect && (len(prev) == 0 || !prev[0].redirect || settings.address != prev[0].address) {
				if settings.address == "" {
					logf(proxyguard.LevelWarn, "proxyguard: leakwatch.redirect_system_proxy is on but no mixed inbound is configured to publish — add one to singbox.overrides.extra_inbounds")
				} else {
					logf(proxyguard.LevelInfo, "proxyguard: a system proxy pointing outside the pilot will be repointed to "+settings.address)
				}
			}
			g.Acquire(ctx, settings.entries)
		},
		watch: func(ctx context.Context, set []proxyGuardSettings) {
			g.WatchRuntime(ctx, set[0].entries)
		},
	}
}

func leakWatchBinding(g *leakwatch.Guard) *binding[leakwatch.WatchConfig] {
	return &binding[leakwatch.WatchConfig]{
		name: "leakwatch",
		derive: func(cfg *config.Config, profile string) []leakwatch.WatchConfig {
			settings := leakwatch.WatchConfigFor(cfg, profile)
			if len(settings.Doors) == 0 && len(settings.Seats) == 0 {
				return nil
			}
			return []leakwatch.WatchConfig{settings}
		},
		equal: func(next, prev []leakwatch.WatchConfig) bool { return reflect.DeepEqual(next, prev) },
		acquire: func(_ context.Context, next, _ []leakwatch.WatchConfig) {
			var current leakwatch.WatchConfig
			if len(next) > 0 {
				current = next[0]
			}
			g.Reconfigure(current)
		},
		watch: func(ctx context.Context, set []leakwatch.WatchConfig) {
			g.Watch(ctx, set[0].Doors, set[0].Seats)
		},
	}
}

// boundGuard is the type-erased view the binder drives.
type boundGuard interface {
	prime(ctx context.Context, cfg *config.Config, profile string)
	start(ctx context.Context)
	stop()
	rebind(ctx context.Context, cfg *config.Config, profile string) (changed bool, size int)
	label() string
}

type activeConfig struct {
	cfg     *config.Config
	profile string
}

type guardBinder struct {
	guards  []boundGuard
	logf    func(msg string)
	updates chan activeConfig
	mu      sync.Mutex // serialises prime/start with run on the same guards
}

func newGuardBinder(logf func(string), guards ...boundGuard) *guardBinder {
	if logf == nil {
		logf = func(string) {}
	}
	return &guardBinder{guards: guards, logf: logf, updates: make(chan activeConfig, 1)}
}

// add registers one more guard after construction and primes it on the same
// startup snapshot. Must happen before start.
func (gb *guardBinder) add(ctx context.Context, cfg *config.Config, profile string, g boundGuard) {
	gb.mu.Lock()
	defer gb.mu.Unlock()
	gb.guards = append(gb.guards, g)
	g.prime(ctx, cfg, profile)
}

// newMembers returns the elements of next that prev does not contain.
func newMembers(next, prev []string) []string {
	old := make(map[string]bool, len(prev))
	for _, v := range prev {
		old[strings.ToLower(v)] = true
	}
	var out []string
	for _, v := range next {
		if !old[strings.ToLower(v)] {
			out = append(out, v)
		}
	}
	return out
}

// prime derives every set from the startup snapshot and acquires it. Runs
// before the pre-flight doctor, as the one-shot Acquire calls always did.
func (gb *guardBinder) prime(ctx context.Context, cfg *config.Config, profile string) {
	gb.mu.Lock()
	defer gb.mu.Unlock()
	for _, g := range gb.guards {
		g.prime(ctx, cfg, profile)
	}
}

// start launches every guard's watch loop on its primed set.
func (gb *guardBinder) start(ctx context.Context) {
	gb.mu.Lock()
	defer gb.mu.Unlock()
	for _, g := range gb.guards {
		g.start(ctx)
	}
}

// notify hands the binder the configuration now in effect. Latest wins and it
// never blocks: it runs on the orchestrator's goroutine.
func (gb *guardBinder) notify(cfg *config.Config, profile string) {
	st := activeConfig{cfg: cfg, profile: profile}
	for {
		select {
		case gb.updates <- st:
			return
		default:
		}
		select {
		case <-gb.updates: // drop the stale pending update
		default:
		}
	}
}

// run applies updates until ctx ends, then stops every loop and returns, so
// the deferred guard Release calls never race a loop.
func (gb *guardBinder) run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			gb.mu.Lock()
			for _, g := range gb.guards {
				g.stop()
			}
			gb.mu.Unlock()
			return
		case st := <-gb.updates:
			gb.apply(ctx, st)
		}
	}
}

func (gb *guardBinder) apply(ctx context.Context, st activeConfig) {
	gb.mu.Lock()
	defer gb.mu.Unlock()
	var moved []string
	for _, g := range gb.guards {
		if changed, n := g.rebind(ctx, st.cfg, st.profile); changed {
			moved = append(moved, fmt.Sprintf("%s (%d)", g.label(), n))
		}
	}
	if len(moved) > 0 {
		gb.logf(fmt.Sprintf("guards follow profile %q: rebound %s", st.profile, strings.Join(moved, ", ")))
	}
}
