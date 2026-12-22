package ipnotify

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// LinkState mirrors process.LinkState verbatim — same constants in the same
// order so a cast on the consumer side is a no-op. We define it here, rather
// than importing process, to avoid the circular dependency that would form
// once process.adapter_watcher.go starts importing this package (B81.4).
type LinkState int

const (
	// LinkDown is published when the adapter is absent (LayerPresence) or
	// present-but-not-operational (LayerOperational).
	LinkDown LinkState = iota
	// LinkUp is published when the adapter is present (LayerPresence) or
	// present-AND-FlagUp (LayerOperational).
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

// Layer selects which adapter health question the subscription asks. The two
// values map 1-to-1 to the AdapterPresent / AdapterOperationallyUp checkers in
// internal/process, which is the substring-matching semantics every consumer
// in the codebase already expects.
type Layer int

const (
	// LayerPresence answers "does the OS list any interface whose name
	// matches?" — the AdapterPresent question. Used by activator/launch and
	// activator/attach so they react the moment a TUN appears or disappears.
	LayerPresence Layer = iota
	// LayerOperational answers "is the matching interface listed AND flagged
	// up?" — the AdapterOperationallyUp question. Used by dnscleanup and
	// tunnelhealth so they only react after the carrier comes up.
	LayerOperational
)

func (l Layer) String() string {
	switch l {
	case LayerPresence:
		return "presence"
	case LayerOperational:
		return "operational"
	}
	return "?"
}

// MIB_NOTIFICATION_TYPE constants (netioapi.h). Exported because B83
// (wintunguard event-driven) discriminates on these in its raw firehose
// consumer — Add/Parameter/Initial trigger the re-Disable hysteresis timer,
// Delete cancels a pending timer.
const (
	MibParameterNotification uint32 = 0 // MibParameterNotification
	MibAddInstance           uint32 = 1 // MibAddInstance
	MibDeleteInstance        uint32 = 2 // MibDeleteInstance
	MibInitialNotification   uint32 = 3 // MibInitialNotification (when InitialNotification=TRUE)
)

// Event is the raw kernel notification flattened into a Go-friendly struct.
// B83 (wintunguard) consumes this firehose directly because it needs per-LUID
// filtering, not the substring/LinkState abstraction.
type Event struct {
	// LUID is InterfaceLuid from MIB_IPINTERFACE_ROW, the stable kernel
	// identifier for the adapter. Pair with winnet.IfTable2 to resolve to a
	// human-readable Alias when needed.
	LUID uint64
	// Family is the IP address family the change applies to: AF_INET (2),
	// AF_INET6 (23), or AF_UNSPEC (0) for the "all families" subscription.
	Family uint16
	// NotificationType is one of the Mib* constants above.
	NotificationType uint32
}

// Source is the production interface every consumer in this package code
// path talks to. Both the event-driven and the polling implementation satisfy
// it; New decides which one the caller gets.
type Source interface {
	// Subscribe returns a buffered channel that publishes LinkState
	// transitions for the adapter whose name matches `name` under `layer`'s
	// semantics. The initial state is published synchronously BEFORE return
	// (consumers rely on this for their first-tick behaviour). The channel
	// is closed when ctx is cancelled or when Close is called on the Source.
	Subscribe(ctx context.Context, name string, layer Layer) <-chan LinkState

	// SubscribeRaw returns the unfiltered firehose of MIB notifications. B83
	// (wintunguard) is the only consumer; everyone else uses Subscribe.
	// Returns ErrNotSupported when the underlying source is the polling
	// fallback (raw events do not exist without the kernel callback).
	SubscribeRaw(ctx context.Context) (<-chan Event, error)

	// Close releases all OS handles and closes every subscriber channel.
	// On Windows this calls CancelMibChangeNotify2 BEFORE draining the raw
	// queue, so no in-flight callback can write into a closed channel.
	Close() error
}

// ErrNotSupported is returned by New("event", ...) when the kernel callback
// could not be registered (non-Windows, hardened SKU, missing iphlpapi proc).
// In "auto" mode the error is swallowed and the polling fallback is returned
// instead.
var ErrNotSupported = errors.New("ipnotify: kernel event source not available")

// AdapterChecker is the seam the pollingSource calls to learn the current
// presence/operational state for `name` under `layer`. Production code wires
// this to process.AdapterPresent / process.AdapterOperationallyUp via the
// adapter shim in adapter_watcher_windows.go. Tests substitute a scripted
// closure (no syscalls).
type AdapterChecker func(name string, layer Layer) bool

// LogFunc is the optional logger New accepts. nil logs nothing — useful for
// tests. Production callers pass a closure that forwards into zerolog.
type LogFunc func(level, msg string)

// New returns a Source. mode is one of:
//
//   - "auto":  try event-source; on ErrNotSupported, log once at INFO and
//     fall through to polling. Default everywhere.
//   - "event": try event-source; return the error unchanged on failure. Used
//     by tests that need to assert the event path is actually live.
//   - "poll":  skip the event source entirely. The rollback knob exposed via
//     env (VPNPILOT_ADAPTER_WATCH=poll) and config
//     (supervisor.adapter_watch_mode: poll).
//
// The polling source is wired with checker=defaultAdapterChecker by default;
// callers that want a different checker (the adapter shim in
// adapter_watcher_windows.go) construct it via NewPollingSource directly.
func New(mode string, log LogFunc) (Source, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "", "auto":
		src, err := newEventSource(log)
		if err == nil {
			return src, nil
		}
		if log != nil {
			log("info", fmt.Sprintf("ipnotify: event source unavailable (%v) — falling back to polling", err))
		}
		return NewPollingSource(nil, 0), nil
	case "event":
		return newEventSource(log)
	case "poll":
		if log != nil {
			log("info", "ipnotify: poll mode forced — kernel event source disabled")
		}
		return NewPollingSource(nil, 0), nil
	default:
		return nil, fmt.Errorf("ipnotify: unknown mode %q (want auto|event|poll)", mode)
	}
}

// pollingSource preserves byte-identical semantics of the legacy
// process.watchAdapterWith loop so the rollback knob is a behavioural no-op
// against pre-B81. The only difference is the seam: instead of hard-wiring
// AdapterPresent/AdapterOperationallyUp inside the loop, the checker is
// injected so the package has no dependency on internal/process.
type pollingSource struct {
	checker  AdapterChecker
	interval time.Duration
}

// NewPollingSource constructs a Source that polls `checker` every `interval`.
// A zero or negative interval falls back to DefaultPollInterval (5s — matches
// process.DefaultWatchInterval). A nil checker treats every adapter as absent
// (LinkDown forever) — useful for tests that only care about ctx-cancellation
// behaviour. The production wiring in internal/process passes a real checker.
func NewPollingSource(checker AdapterChecker, interval time.Duration) Source {
	if interval <= 0 {
		interval = DefaultPollInterval
	}
	if checker == nil {
		checker = func(string, Layer) bool { return false }
	}
	return &pollingSource{checker: checker, interval: interval}
}

// DefaultPollInterval is the legacy 5s cadence inherited from
// process.DefaultWatchInterval. Kept identical so the rollback is a true
// byte-identical revert to pre-B81 behaviour.
const DefaultPollInterval = 5 * time.Second

// Subscribe ports the body of process.watchAdapterWith verbatim except for
// the channel element type (LinkState instead of process.LinkState — same
// constant values) and the parameterised checker. Initial state goes out
// synchronously before the ticker starts so the consumer never misses the
// starting condition.
func (p *pollingSource) Subscribe(ctx context.Context, name string, layer Layer) <-chan LinkState {
	out := make(chan LinkState, 4)
	checker := p.checker
	interval := p.interval

	go func() {
		defer close(out)

		state := LinkDown
		if checker(name, layer) {
			state = LinkUp
		}
		// First publish is non-blocking-with-ctx-fallback: consumers should
		// always see the initial state, but a walked-away consumer must not
		// wedge the watcher goroutine for the full polling interval.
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
				if checker(name, layer) {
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

// SubscribeRaw on the polling source returns ErrNotSupported — raw events
// only exist when the kernel callback is registered. B83 (wintunguard) is
// the only intended caller, and it has its own polling fallback for this
// case.
func (p *pollingSource) SubscribeRaw(ctx context.Context) (<-chan Event, error) {
	return nil, ErrNotSupported
}

// Close is a no-op for the polling source — every Subscribe goroutine is
// owned by its own ctx, not the source. Returning nil keeps the call site
// symmetric with the event source.
func (p *pollingSource) Close() error { return nil }
