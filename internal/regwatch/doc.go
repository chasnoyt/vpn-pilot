// Package regwatch is a thin wrapper around RegNotifyChangeKeyValue +
// CreateEvent + WaitForMultipleObjects + re-arm — kernel-event-driven
// registry change notifications, replacing 30s polling loops in
// proxyguard/nrptguard (B82).
//
// One-shot semantics. RegNotifyChangeKeyValue is single-shot: every call
// arms one notification, then the kernel signals the bound event handle
// once and the registration is consumed. Owning goroutine must re-arm
// on every wake. Between the wake and the re-arm there is a small race
// window where bursts of writes coalesce into a single observed event;
// callers must be idempotent across coalescing. The trailing-edge
// Debounce(window) helper amortises burst floors over the chosen
// window — both guards use 250ms.
//
// Threading. The owner goroutine pins itself to an OS thread via
// runtime.LockOSThread and ORs REG_NOTIFY_THREAD_AGNOSTIC into the
// filter flags. Without that flag, Go's M-migration would silently
// invalidate the registration when the goroutine moves to a different
// M between syscalls (Win8+, project Windows-only).
//
// Cancellation. Ctx-cancel is propagated through a manual-reset
// stopEvent handle; a sibling goroutine calls SetEvent on ctx.Done.
// The owner waits on both the registry event and stopEvent via
// WaitForMultipleObjects, then closes the output chan and releases
// every handle in defer'd cleanup before returning.
//
// FellBack. Watch returns FellBack(true) on setup failure (open key,
// CreateEvent, first arm). Callers use this to log INFO and degrade
// to legacy polling — the package never poll-fallbacks itself.
//
// Non-Windows builds compile but always return FellBack(true) +
// "not supported on this platform" error.
package regwatch
