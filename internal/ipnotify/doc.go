// Package ipnotify exposes a process-wide event-driven adapter watcher backed
// by iphlpapi!NotifyIpInterfaceChange, with an automatic fall-back to a
// polling source on non-Windows targets or when the syscall is unavailable
// (Server Core / hardened SKUs that return ERROR_NOT_SUPPORTED).
//
// Design rules baked into this package (see docs/dev/PLAN.EVENT-DRIVEN-WATCHERS.md
// B81 for the long form):
//
//   - Exactly ONE windows.NewCallback is installed for the lifetime of the
//     process, registered in init(). NewCallback has a process-wide budget of
//     ~2000 entries and is documented as a leak — registering one per
//     Subscribe would silently exhaust it.
//   - The kernel callback runs on a non-Go thread out of the system thread
//     pool. The callback therefore performs ONE non-blocking send into a
//     buffered rawCh (cap 256, drop-with-counter on overflow) and returns 0.
//     It never calls into Go runtime functions, never blocks, never panics.
//   - A demuxer goroutine reads rawCh, resolves InterfaceLuid → Alias via
//     winnet.IfTable2 (with a short snapshot cache to amortise the syscall
//     across event bursts), matches the alias against subscribed names using
//     the same loose substring semantics as process.AdapterPresent, and
//     forwards a LinkState transition to every matching subscriber.
//   - Subscribe synchronously publishes the current state to the subscriber
//     channel BEFORE returning, mirroring the producer contract that
//     process.WatchAdapter has held since 2026-02. Consumers
//     (activator/launch, activator/attach, dnscleanup) rely on this initial
//     publish for their first-tick semantics.
//   - Close calls iphlpapi!CancelMibChangeNotify2 BEFORE closing rawCh.
//     MSDN guarantees Cancel blocks until all in-flight callbacks have
//     returned, so the demuxer can drain rawCh and exit cleanly with no
//     orphan callback writing into a closed channel.
//
// Subscribers reach the package through the Source interface returned by New.
// The mode argument selects "auto" (try event, fall back to poll on error),
// "event" (event-only, fail New on error — used by tests asserting the event
// path), or "poll" (force the polling source, used as the rollback knob via
// VPNPILOT_ADAPTER_WATCH=poll and supervisor.adapter_watch_mode: poll).
//
// The package deliberately defines its OWN LinkState type to avoid an import
// cycle with internal/process (which will, after B81, import ipnotify from
// adapter_watcher.go). The constant values (LinkDown=0, LinkUp=1) match
// process.LinkState bit-for-bit so the adapter shim on the process side is a
// no-op cast.
package ipnotify
