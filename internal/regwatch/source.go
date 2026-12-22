package regwatch

import (
	"context"
	"time"
)

// Filter is a bit-set of REG_NOTIFY_CHANGE_* flags. Values are OR'able;
// pass to Spec.Filter. The package always ORs REG_NOTIFY_THREAD_AGNOSTIC
// internally so callers never need to worry about M-migration.
type Filter uint32

// REG_NOTIFY_CHANGE_* constants from winreg.h. Mirrored here as named
// Filter values so source.go has no magic numbers and callers can build
// filter sets without importing windows/* in tests.
const (
	// LastSet fires when any value under the key (or, with WatchSubtree,
	// any descendant) is written. Equivalent to REG_NOTIFY_CHANGE_LAST_SET
	// (0x4). This is the workhorse for proxyguard / nrptguard.
	LastSet Filter = 1 << iota

	// Name fires when a subkey is added or deleted. Equivalent to
	// REG_NOTIFY_CHANGE_NAME (0x1). Used by nrptguard to detect rule
	// deletion (each NRPT rule is a subkey under DnsPolicyConfig).
	Name

	// Attr fires when key attributes change. Equivalent to
	// REG_NOTIFY_CHANGE_ATTRIBUTES (0x2). Not currently used by either
	// guard, exposed for completeness.
	Attr

	// Security fires when the security descriptor on the key changes.
	// Equivalent to REG_NOTIFY_CHANGE_SECURITY (0x8). Not currently used.
	Security
)

// Spec describes a single registry-watch subscription.
//
// Spec.Root is typed as RegistryKey, a build-platform alias for
// `golang.org/x/sys/windows/registry.Key` on Windows (so callers pass
// registry.CURRENT_USER / registry.LOCAL_MACHINE directly) and for
// `uintptr` on non-Windows builds (where the registry package is not
// importable). On non-Windows the stub `nativeSource.Watch` always
// errors before reading Root, so the typing difference is invisible
// to test code.
type Spec struct {
	// Root is the predefined hive — registry.CURRENT_USER /
	// registry.LOCAL_MACHINE / etc. on Windows.
	Root RegistryKey

	// Path is the subkey path relative to Root, e.g.
	// `Software\Microsoft\Windows\CurrentVersion\Internet Settings`.
	// Backslash-separated, no leading or trailing slash.
	Path string

	// Filter is a bit-set of LastSet|Name|Attr|Security. Zero is
	// rejected — Watch returns an error if the caller forgot to set it.
	Filter Filter

	// WatchSubtree expands the notification to cover the entire subtree
	// rooted at Path. For LastSet this includes value writes in any
	// descendant; for Name it includes subkey add/delete at any depth.
	WatchSubtree bool
}

// FellBack is a typed bool indicating Watch could not arm the kernel
// notification (key open fail, CreateEvent fail, first arm fail). True
// means callers should log INFO and fall back to polling. False means
// the returned channel is live and event-driven.
type FellBack bool

// Source is the platform-agnostic Watch surface. On Windows the live
// implementation is returned by Native(); on other GOOSes Native()
// returns a stub that always reports FellBack(true).
type Source interface {
	// Watch arms a one-shot RegNotifyChangeKeyValue subscription, then
	// re-arms on every wake until ctx is cancelled. On every wake (or
	// on coalesced bursts within one wake) the returned channel
	// receives a single struct{}{}.
	//
	// The channel is closed when ctx is cancelled or when an
	// unrecoverable error occurs. On setup failure Watch returns
	// (nil, FellBack(true), err) — callers should switch to polling
	// rather than retrying.
	Watch(ctx context.Context, spec Spec) (<-chan struct{}, FellBack, error)
}

// Native returns the live, platform-appropriate Source. On Windows it
// armoured RegNotifyChangeKeyValue; everywhere else it returns a stub
// that always reports FellBack(true) so callers can compile and test
// the surrounding orchestration on dev hosts.
func Native() Source {
	return nativeSource{}
}

// Debounce collapses bursts of inputs to a single trailing-edge event
// per `window`. On first input it starts a timer; every subsequent
// input within the window resets the timer. When the timer fires, one
// event is emitted on the output channel. If ctx is cancelled the
// output channel is closed and the goroutine exits. If `in` closes
// while a debounce is pending, the pending event is flushed before
// closing the output channel.
//
// Pure Go, no syscalls. Safe on every GOOS. Caller responsibilities:
// `window` must be > 0; passing 0 collapses to immediate forwarding
// which defeats the point but is not rejected.
func Debounce(ctx context.Context, in <-chan struct{}, window time.Duration) <-chan struct{} {
	return debounceWith(ctx, in, window, newRealTimer)
}

// debounceTimer is the timer seam Debounce runs on. Production passes
// newRealTimer (a *time.Timer); tests pass a timer they fire by hand, which
// is the only way to assert "cancelled while the burst was still pending"
// without racing the scheduler: a sleep-based test can lose its window on a
// loaded box, the real timer fires, and select picks the tick over ctx.Done()
// — a green contract reported as a leak (B136).
type debounceTimer interface {
	C() <-chan time.Time
	Stop() bool
	Reset(d time.Duration) bool
}

type realTimer struct{ t *time.Timer }

func (r realTimer) C() <-chan time.Time        { return r.t.C }
func (r realTimer) Stop() bool                 { return r.t.Stop() }
func (r realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }

func newRealTimer(d time.Duration) debounceTimer { return realTimer{t: time.NewTimer(d)} }

func debounceWith(ctx context.Context, in <-chan struct{}, window time.Duration, newTimer func(time.Duration) debounceTimer) <-chan struct{} {
	out := make(chan struct{}, 1)
	go func() {
		defer close(out)

		// Lazily-created timer so we never hold a stopped timer at
		// rest. nil timer == quiescent; non-nil == burst pending.
		var timer debounceTimer
		var timerC <-chan time.Time

		// emit publishes one trailing-edge event without blocking the
		// goroutine; if the previous event has not been drained the
		// new one is dropped (idempotent semantics — caller re-Acquires
		// on every receive, missing one within the window is
		// equivalent to coalescing it into the predecessor).
		emit := func() {
			select {
			case out <- struct{}{}:
			default:
			}
		}

		// stopTimer halts and drains the active timer so it never
		// leaks into the next select. Must be called from the owner
		// goroutine — time.Timer is not concurrent-safe.
		stopTimer := func() {
			if timer == nil {
				return
			}
			if !timer.Stop() {
				// Already fired or in-flight — drain the channel so
				// the next select doesn't wake on a stale event.
				select {
				case <-timer.C():
				default:
				}
			}
			timer = nil
			timerC = nil
		}

		for {
			select {
			case <-ctx.Done():
				stopTimer()
				return

			case _, ok := <-in:
				if !ok {
					// Upstream closed: flush any pending event, then
					// exit. Stopping the timer first ensures we don't
					// double-emit if it was about to fire.
					if timer != nil {
						stopTimer()
						emit()
					}
					return
				}
				// Reset window on every input — trailing-edge debounce.
				if timer == nil {
					timer = newTimer(window)
					timerC = timer.C()
				} else {
					if !timer.Stop() {
						// Timer already fired; drain the channel
						// before Reset so the next select doesn't
						// wake on the stale tick.
						select {
						case <-timer.C():
						default:
						}
					}
					timer.Reset(window)
				}

			case <-timerC:
				// Window elapsed without further input — emit the
				// trailing-edge event and return to quiescent state.
				timer = nil
				timerC = nil
				emit()
			}
		}
	}()
	return out
}
