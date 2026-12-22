package process

import (
	"context"
	"net"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/ipnotify"
)

// LinkState is the observed liveness of a network adapter or local port.
// AdapterWatcher and PortProbe both publish transitions between LinkDown and
// LinkUp on a channel — same enum, same producer contract, different sources.
type LinkState int

const (
	LinkDown LinkState = iota
	LinkUp
)

func (s LinkState) String() string {
	switch s {
	case LinkUp:
		return "up"
	case LinkDown:
		return "down"
	}
	return "?"
}

// DefaultWatchInterval is the poll cadence for link watchers when the caller
// doesn't specify one. 5s is fast enough for an operator to notice a VPN
// adapter disappearing without hammering net.Interfaces().
const DefaultWatchInterval = 5 * time.Second

// linkChecker is the seam used by tests — production code calls
// AdapterPresent, tests substitute a closure.
type linkChecker func(name string) bool

// AdapterSource is the consumer-facing source of adapter LinkState transitions.
// B81 introduced this as a thin wrapper around ipnotify.Source so the process
// package can pivot between event-driven (Windows) and polling (fallback)
// implementations without callers changing. Subscribe semantics mirror
// ipnotify.Source.Subscribe:
//
//   - The returned channel receives the initial state synchronously BEFORE the
//     goroutine driving it returns from Subscribe (consumers like
//     activator/launch rely on this for their first-tick behaviour).
//   - The channel is closed when ctx is cancelled.
//   - The Layer argument distinguishes "is the adapter present" (LayerPresence)
//     from "is the adapter operationally up" (LayerOperational).
//
// Close releases any OS handles / background goroutines owned by the source.
// configureAdapterWatch calls Close on the previous source before swapping in
// a new one — without that, repeated configuration (init() then
// ConfigureAdapterWatch from run.go) leaks the original eventSource: its
// iphlpapi callback stays registered and its demuxer keeps competing with
// the new source for events on the process-wide rawCh, swallowing roughly
// half the kernel notifications.
type AdapterSource interface {
	Subscribe(ctx context.Context, name string, layer Layer) <-chan LinkState
	Close() error
}

// Layer mirrors ipnotify.Layer at the process-package boundary. LayerPresence
// asks "is the adapter listed?" (AdapterPresent semantics), LayerOperational
// asks "is the adapter listed AND flagged up?" (AdapterOperationallyUp). Same
// constant values as ipnotify.Layer so the shim is a no-op cast.
type Layer int

const (
	LayerPresence Layer = iota
	LayerOperational
)

// defaultAdapterSource is the package-level AdapterSource every WatchAdapter /
// WatchAdapterUp call delegates to. Initialised to a polling source backed by
// the legacy AdapterPresent / AdapterOperationallyUp checkers so non-Windows
// builds and tests have a working default without any init() side effects.
// adapter_watcher_windows.go's init() upgrades this to the event-driven source.
var (
	defaultAdapterSourceMu sync.RWMutex
	defaultAdapterSource   AdapterSource = newPollingAdapterSource()
)

// getDefaultAdapterSource returns the current process-wide AdapterSource. The
// mutex is needed because ConfigureAdapterWatch + SetDefaultSourceForTest can
// swap the source out at runtime; production code only reads it.
func getDefaultAdapterSource() AdapterSource {
	defaultAdapterSourceMu.RLock()
	defer defaultAdapterSourceMu.RUnlock()
	return defaultAdapterSource
}

// setDefaultAdapterSource swaps the package-level source. Returns the previous
// value so callers can restore it on cleanup.
func setDefaultAdapterSource(src AdapterSource) AdapterSource {
	defaultAdapterSourceMu.Lock()
	defer defaultAdapterSourceMu.Unlock()
	prev := defaultAdapterSource
	if src != nil {
		defaultAdapterSource = src
	}
	return prev
}

// SetDefaultSourceForTest swaps the process-wide AdapterSource for testing.
// Returns a restore-function the caller MUST defer — otherwise the swap leaks
// across tests and silently breaks unrelated suites. Not intended for
// production code; production swaps happen via ConfigureAdapterWatch.
func SetDefaultSourceForTest(src AdapterSource) (restore func()) {
	prev := setDefaultAdapterSource(src)
	return func() {
		setDefaultAdapterSource(prev)
	}
}

// SubscribeRawAdapterEvents exposes the process-wide event source's raw MIB
// notification firehose for per-LUID consumers (B83: wintunguard's
// event-driven re-Disable). Returns ipnotify.ErrNotSupported when the current
// default source is polling-backed or a test fake without raw support —
// callers fall back to their own polling.
//
// Going through the package-wide default source matters: the kernel-callback
// demux channel is process-wide, and constructing a second ipnotify event
// source would re-introduce the demuxer race ConfigureAdapterWatch's
// prev.Close() exists to prevent.
func SubscribeRawAdapterEvents(ctx context.Context) (<-chan ipnotify.Event, error) {
	if s, ok := getDefaultAdapterSource().(*ipnotifyAdapterSource); ok {
		return s.inner.SubscribeRaw(ctx)
	}
	return nil, ipnotify.ErrNotSupported
}

// WatchAdapter publishes LinkState transitions for `name` under LayerPresence
// semantics ("is the OS listing any matching interface?"). The `interval`
// parameter is preserved in the signature for callsite compatibility but is
// ignored by the event-driven source — kernel notifications come when they
// come. The polling fallback uses its own configured interval
// (DefaultWatchInterval) instead of this argument so the rollback knob is a
// behavioural superset of the legacy poll loop. Channel semantics: initial
// state is published synchronously before Subscribe returns; the channel is
// closed when ctx is cancelled.
func WatchAdapter(ctx context.Context, name string, interval time.Duration) <-chan LinkState {
	_ = interval // see doc comment — preserved for callsite compat
	return getDefaultAdapterSource().Subscribe(ctx, name, LayerPresence)
}

// WatchAdapterUp is the layer-2 variant of WatchAdapter. Where WatchAdapter
// answers "does the OS see this adapter at all", WatchAdapterUp answers "does
// the OS think it's operationally up" — i.e. present AND FlagUp. Opt-in via
// ClientSpec.AdapterWatcher. Same producer contract and ctx semantics.
func WatchAdapterUp(ctx context.Context, name string, interval time.Duration) <-chan LinkState {
	_ = interval // see WatchAdapter doc comment
	return getDefaultAdapterSource().Subscribe(ctx, name, LayerOperational)
}

// watchAdapterWith preserves the legacy poll-loop shape so adapter_watcher_test.go
// can keep driving WatchAdapter through scripted linkChecker closures without
// going through the AdapterSource abstraction. Production code does NOT call
// this — WatchAdapter delegates to defaultAdapterSource.Subscribe. The tests
// remain valuable because the pollingSource Subscribe implementation lives in
// ipnotify and has its own dedicated tests there; this loop is the thinnest
// proof that the linkChecker → LinkState transition rule stayed intact across
// the B81 refactor.
func watchAdapterWith(ctx context.Context, name string, interval time.Duration, check linkChecker) <-chan LinkState {
	if interval <= 0 {
		interval = DefaultWatchInterval
	}
	out := make(chan LinkState, 4)

	go func() {
		defer close(out)

		state := LinkDown
		if check(name) {
			state = LinkUp
		}
		// First publish is non-blocking-with-fallback: consumers should always
		// see the initial state, but we never want to wedge the watcher if
		// they've walked away.
		select {
		case out <- state:
		case <-ctx.Done():
			return
		}

		tick := time.NewTicker(interval)
		defer tick.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				next := LinkDown
				if check(name) {
					next = LinkUp
				}
				if next == state {
					continue
				}
				state = next
				select {
				case out <- state:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	return out
}

// newPollingAdapterSource constructs the default polling-backed AdapterSource.
// It bridges the local linkChecker semantics (AdapterPresent /
// AdapterOperationallyUp) to ipnotify.NewPollingSource by translating the
// (name, Layer) checker call into the appropriate function on this side.
// Cross-platform: non-Windows builds and Windows builds whose event-source
// init fails both end up here.
func newPollingAdapterSource() AdapterSource {
	checker := func(name string, layer ipnotify.Layer) bool {
		switch layer {
		case ipnotify.LayerOperational:
			return AdapterOperationallyUp(name)
		default:
			return AdapterPresent(name)
		}
	}
	src := ipnotify.NewPollingSource(checker, DefaultWatchInterval)
	return &ipnotifyAdapterSource{inner: src}
}

// ipnotifyAdapterSource wraps an ipnotify.Source so it satisfies the
// process.AdapterSource interface. The translation between Layer types is a
// no-op cast (the constant values match) but going through an explicit
// function keeps the boundary readable and gives us a single point to evolve
// if the enums ever diverge.
type ipnotifyAdapterSource struct {
	inner ipnotify.Source
}

func (s *ipnotifyAdapterSource) Subscribe(ctx context.Context, name string, layer Layer) <-chan LinkState {
	innerCh := s.inner.Subscribe(ctx, name, toIpnotifyLayer(layer))
	out := make(chan LinkState, 4)
	// Bridge ipnotify.LinkState → process.LinkState. The constants match
	// bit-for-bit, but a dedicated conversion func documents the boundary and
	// gives us a single seam to evolve if the enums ever diverge.
	go func() {
		defer close(out)
		for ls := range innerCh {
			select {
			case out <- fromIpnotifyLinkState(ls):
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

// Close delegates to the wrapped ipnotify.Source. configureAdapterWatch calls
// this on the previous default before installing a new source — see the
// AdapterSource interface comment for the leak this prevents.
func (s *ipnotifyAdapterSource) Close() error {
	if s.inner == nil {
		return nil
	}
	return s.inner.Close()
}

func toIpnotifyLayer(l Layer) ipnotify.Layer {
	if l == LayerOperational {
		return ipnotify.LayerOperational
	}
	return ipnotify.LayerPresence
}

func fromIpnotifyLinkState(ls ipnotify.LinkState) LinkState {
	if ls == ipnotify.LinkUp {
		return LinkUp
	}
	return LinkDown
}

// ConfigureAdapterWatch re-initialises the process-wide AdapterSource based on
// a runtime mode knob ("auto" | "event" | "poll" | ""). Called once at startup
// from cmd/watchdog/run.go BEFORE any guard/watcher constructs subscriptions.
// On a Windows host with mode=auto (or "") it tries the event-driven kernel
// notification source and falls back to polling on failure; mode=poll forces
// polling unconditionally (rollback knob); mode=event forces event-driven and
// returns the underlying error if unavailable.
//
// logFn receives ipnotify diagnostics — most importantly the success line
// "event-driven source registered", which is the live evidence that B81 is
// actually on (B85). nil falls back to the package's stderr logger.
//
// Implementation lives in adapter_watcher_windows.go (real) and
// adapter_watcher_other.go (no-op). Both write into the same package-level
// defaultAdapterSource via setDefaultAdapterSource.
func ConfigureAdapterWatch(mode string, logFn func(level, msg string)) error {
	return configureAdapterWatch(strings.TrimSpace(mode), logFn)
}

// AdapterPresent returns true if a network interface whose name matches `name`
// (case-insensitive, or whose name contains `name` lowercased) is currently
// listed by the OS. Shared between the TUN cleanup path (existence check
// before/after PowerShell) and the adapter watcher (polling liveness).
func AdapterPresent(name string) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	needle := strings.ToLower(name)
	for _, ifc := range ifaces {
		if strings.EqualFold(ifc.Name, name) || strings.Contains(strings.ToLower(ifc.Name), needle) {
			return true
		}
	}
	return false
}

// AdapterOperationallyUp returns true iff a matching interface is present AND
// the OS has flagged it as up (not admin-disabled, no carrier drop). This is
// layer 2 health — layer 1 is AdapterPresent. Used by WatchAdapterUp.
func AdapterOperationallyUp(name string) bool {
	ifaces, err := net.Interfaces()
	if err != nil {
		return false
	}
	needle := strings.ToLower(name)
	for _, ifc := range ifaces {
		if !(strings.EqualFold(ifc.Name, name) || strings.Contains(strings.ToLower(ifc.Name), needle)) {
			continue
		}
		return ifc.Flags&net.FlagUp != 0
	}
	return false
}
