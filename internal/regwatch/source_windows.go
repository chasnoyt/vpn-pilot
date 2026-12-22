//go:build windows

package regwatch

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"syscall"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// RegistryKey on Windows is `golang.org/x/sys/windows/registry.Key`
// directly, so callers can pass registry.CURRENT_USER / LOCAL_MACHINE
// to Spec.Root verbatim with no conversion. The alias keeps source.go
// (where Spec is declared) free of any Windows-only import.
type RegistryKey = registry.Key

// Win32 constants we need that aren't all re-exported by
// golang.org/x/sys/windows.
const (
	// keyNotify is the minimum access right required to call
	// RegNotifyChangeKeyValue on a key handle. Mirrors KEY_NOTIFY (0x10)
	// from winreg.h. The Go registry package only re-exports a curated
	// subset (QUERY_VALUE/SET_VALUE/etc.) so we define this locally.
	keyNotify uint32 = 0x0010

	// regNotifyThreadAgnostic decouples the notification from the
	// thread that armed it. Without it Go's M-migration would silently
	// drop the registration when the goroutine moves to a different M
	// between syscalls. Mirrors REG_NOTIFY_THREAD_AGNOSTIC (0x10000000)
	// from winreg.h. Win8+ only — project is Windows 10+ anyway.
	regNotifyThreadAgnostic uint32 = 0x10000000

	// REG_NOTIFY_CHANGE_* bit values from winreg.h, mapped from our
	// platform-agnostic Filter type. Kept here so source.go has no
	// magic numbers and the syscall layer is the only place that
	// touches the raw winreg ABI.
	regNotifyChangeName       uint32 = 0x00000001
	regNotifyChangeAttributes uint32 = 0x00000002
	regNotifyChangeLastSet    uint32 = 0x00000004
	regNotifyChangeSecurity   uint32 = 0x00000008
)

// nativeSource is the live RegNotifyChangeKeyValue-backed Source on
// Windows. Stateless — every Watch call owns its own handle set and
// goroutine; concurrent Watch calls do not share resources.
type nativeSource struct{}

// Watch arms RegNotifyChangeKeyValue on Spec.Path with the requested
// filter and returns a channel that fires once per kernel wake (after
// any burst-coalescing the kernel performs inside the one-shot race
// window). Cleanup on ctx.Done is bounded by the wake latency of
// WaitForMultipleObjects on the stopEvent handle, which is sub-ms.
//
// Setup failures (key open, CreateEvent, first arm) return
// (nil, FellBack(true), err) so callers can log INFO and degrade to
// polling without retry storms.
func (nativeSource) Watch(ctx context.Context, spec Spec) (<-chan struct{}, FellBack, error) {
	if spec.Filter == 0 {
		return nil, FellBack(true), errors.New("regwatch: empty Filter")
	}
	rawFilter, err := filterToRaw(spec.Filter)
	if err != nil {
		return nil, FellBack(true), err
	}
	// REG_NOTIFY_THREAD_AGNOSTIC is mandatory under Go: without it the
	// runtime's M-migration silently invalidates the registration.
	rawFilter |= regNotifyThreadAgnostic

	// Open the target key with KEY_NOTIFY access. registry.OpenKey
	// already encodes KEY_WOW64_*-aware path resolution so we don't
	// need to call RegOpenKeyExW ourselves.
	k, err := registry.OpenKey(spec.Root, spec.Path, keyNotify)
	if err != nil {
		return nil, FellBack(true), fmt.Errorf("regwatch: open key %q: %w", spec.Path, err)
	}

	// Manual-reset notification event: kernel signals it, we reset it
	// before re-arming. Manual-reset is required because we read its
	// state under WaitForMultipleObjects and reset it explicitly; an
	// auto-reset event would race with the stopEvent waiter.
	eventH, err := windows.CreateEvent(nil, 1 /* manualReset */, 0 /* initialState */, nil)
	if err != nil {
		k.Close()
		return nil, FellBack(true), fmt.Errorf("regwatch: CreateEvent: %w", err)
	}

	// Separate event for ctx-cancellation. A sibling goroutine signals
	// it on ctx.Done; the owner goroutine wakes from
	// WaitForMultipleObjects, observes which handle won, and cleans up.
	stopH, err := windows.CreateEvent(nil, 1 /* manualReset */, 0, nil)
	if err != nil {
		windows.CloseHandle(eventH)
		k.Close()
		return nil, FellBack(true), fmt.Errorf("regwatch: CreateEvent(stop): %w", err)
	}

	// First arm before returning from Watch — if RegNotifyChangeKeyValue
	// rejects the request (rare; usually permission), we want to
	// surface it as a setup error not a silent quiescent channel.
	if err := windows.RegNotifyChangeKeyValue(
		windows.Handle(k),
		spec.WatchSubtree,
		rawFilter,
		eventH,
		true, /* asynchronous */
	); err != nil {
		windows.CloseHandle(stopH)
		windows.CloseHandle(eventH)
		k.Close()
		return nil, FellBack(true), fmt.Errorf("regwatch: RegNotifyChangeKeyValue: %w", err)
	}

	out := make(chan struct{}, 1)

	// Ctx-watcher goroutine: bridges Go's ctx-cancellation to the
	// Win32 event-handle world. Single SetEvent call, then exits.
	go func() {
		<-ctx.Done()
		windows.SetEvent(stopH)
	}()

	// Owner goroutine: holds all the handles, runs the wait+re-arm
	// loop, and is the only goroutine that touches eventH / stopH / k.
	go func() {
		// Lock to OS thread to keep Win32 handle ownership predictable
		// even though REG_NOTIFY_THREAD_AGNOSTIC is set. Cheap and
		// matches the threading model documented in the MS sample.
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(out)
		defer k.Close()
		defer windows.CloseHandle(stopH)
		defer windows.CloseHandle(eventH)

		// Handle order matters: WaitForMultipleObjects returns the
		// *lowest* signaled index when multiple handles are signaled
		// simultaneously, so put the registry event first to bias
		// toward processing pending registry events before honouring
		// a cancel that arrived in the same wake.
		handles := []windows.Handle{eventH, stopH}

		// emit drops on full buffer — callers re-Acquire on every
		// receive, so two coalesced wakes is functionally equivalent
		// to one (same as the kernel's own burst-coalescing inside
		// the one-shot race window).
		emit := func() {
			select {
			case out <- struct{}{}:
			default:
			}
		}

		for {
			// INFINITE wait — both wake conditions are explicit
			// event-handle signals; there is no timeout case.
			event, err := windows.WaitForMultipleObjects(handles, false, windows.INFINITE)
			if err != nil {
				// Unrecoverable wait error: cleanup runs via defers
				// and the channel closes. Caller saw event-driven
				// mode succeed at Watch-time, so this is treated as
				// a runtime degradation, not a setup failure.
				return
			}
			// WAIT_OBJECT_0 == 0; event index is relative to it.
			switch event {
			case 0:
				// Registry change event signaled. Reset before re-arm
				// so we don't immediately re-fire on a stale signal.
				if err := windows.ResetEvent(eventH); err != nil {
					return
				}
				emit()
				// Re-arm. RegNotifyChangeKeyValue is one-shot — every
				// wake consumes the registration and the next change
				// is missed until we arm again. Bursts between the
				// wake and this call coalesce into the next wake's
				// single event, which is exactly why callers debounce.
				if err := windows.RegNotifyChangeKeyValue(
					windows.Handle(k),
					spec.WatchSubtree,
					rawFilter,
					eventH,
					true, /* asynchronous */
				); err != nil {
					return
				}
			case 1:
				// Stop event signaled — ctx cancelled. Cleanup runs
				// via defers in LIFO order: close(out) last so any
				// in-flight emit drains before consumers observe EOF.
				return
			default:
				// WAIT_ABANDONED, WAIT_TIMEOUT (unexpected with
				// INFINITE), or an unknown status — treat as a wait
				// failure and exit. Defers handle cleanup.
				return
			}
		}
	}()

	return out, FellBack(false), nil
}

// filterToRaw converts the platform-agnostic Filter bit-set into the
// raw REG_NOTIFY_CHANGE_* mask consumed by RegNotifyChangeKeyValue.
// Any unknown bits in `f` are rejected so a future Filter constant
// added in source.go without a matching mapping here surfaces at
// Watch-time rather than silently arming a partial subscription.
func filterToRaw(f Filter) (uint32, error) {
	var out uint32
	if f&LastSet != 0 {
		out |= regNotifyChangeLastSet
	}
	if f&Name != 0 {
		out |= regNotifyChangeName
	}
	if f&Attr != 0 {
		out |= regNotifyChangeAttributes
	}
	if f&Security != 0 {
		out |= regNotifyChangeSecurity
	}
	known := LastSet | Name | Attr | Security
	if f&^known != 0 {
		return 0, fmt.Errorf("regwatch: unknown Filter bits 0x%x", uint32(f&^known))
	}
	if out == 0 {
		// Empty filter (already caught above for f==0; this guards
		// against the degenerate case where every bit is unknown).
		return 0, errors.New("regwatch: no known Filter bits set")
	}
	return out, nil
}

// Compile-time sanity: keyNotify must match syscall.KEY_NOTIFY exactly,
// so a future syscall package update that diverges is caught at build
// time rather than at runtime as an opaque access-denied.
var _ = [1]struct{}{}[keyNotify^syscall.KEY_NOTIFY]
