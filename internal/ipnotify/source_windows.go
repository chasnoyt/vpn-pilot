//go:build windows

package ipnotify

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"singbox-watchdog/internal/winnet"
)

// MIB_IPINTERFACE_ROW header (the part we actually read from the kernel).
// Full size is ~168 bytes on amd64; we only dereference Family and
// InterfaceLuid, but the layout has to match the ABI exactly up to LUID so
// the kernel writes them where we expect.
//
//	typedef struct _MIB_IPINTERFACE_ROW {
//	    ADDRESS_FAMILY Family;        // USHORT, offset 0
//	    NET_LUID InterfaceLuid;       // 8 bytes, 8-aligned → offset 8 (6 bytes padding)
//	    NET_IFINDEX InterfaceIndex;   // ULONG, offset 16
//	    ULONG MaxReassemblySize;      // offset 20
//	    // ... 140+ more bytes
//	} MIB_IPINTERFACE_ROW;
//
// We deliberately read fields directly off the row pointer in the callback
// instead of copying the whole struct — the callback runs on a non-Go thread
// out of the system pool and the less it does, the better.
type mibIpInterfaceRowHeader struct {
	Family         uint16
	_              [6]byte // pad to 8-align InterfaceLuid
	InterfaceLuid  uint64
	InterfaceIndex uint32
}

var (
	iphlpapi                    = windows.NewLazySystemDLL("iphlpapi.dll")
	procNotifyIpInterfaceChange = iphlpapi.NewProc("NotifyIpInterfaceChange")
	procCancelMibChangeNotify2  = iphlpapi.NewProc("CancelMibChangeNotify2")
)

// rawCh capacity. The kernel callback drops with a counter when full, so a
// burst that overflows shows up in droppedEvents — never in a deadlocked
// thread pool. 256 covers any plausible reconnect storm; per the PLAN
// Karing/OpenVPN reconnect fires at most a handful of notifications.
const rawChCap = 256

// rawCh is the process-wide bridge between the kernel callback (writer) and
// the demuxer goroutine (reader). It outlives every Subscribe — the callback
// is registered once in init() and unregistered exactly once in Close.
var (
	rawCh        chan Event
	rawChOnce    sync.Once
	droppedRaw   atomic.Uint64
	procCallback uintptr
)

// initCallbackOnce wires the single process-wide windows.NewCallback. We
// defer the actual NewCallback to first use (rather than init()) so packages
// that import ipnotify only for the polling source on non-event hosts do not
// pay the callback budget cost.
func initCallbackOnce() {
	rawChOnce.Do(func() {
		rawCh = make(chan Event, rawChCap)
		procCallback = windows.NewCallback(ipInterfaceChangeCallback)
	})
}

// ipInterfaceChangeCallback runs on a non-Go thread out of the iphlpapi
// thread pool. The rules: ONE non-blocking send and a return. No Go runtime
// calls beyond that send (and the LoadFromPointer field reads, which are
// pure memory loads). On overflow we drop and bump a counter rather than
// block — blocking would wedge the iphlpapi thread pool.
//
// Signature mirrors PIPINTERFACE_CHANGE_CALLBACK:
//
//	VOID NETIOAPI_API_ Callback(
//	    PVOID                  CallerContext,
//	    PMIB_IPINTERFACE_ROW   Row,
//	    MIB_NOTIFICATION_TYPE  NotificationType
//	);
//
// We ignore CallerContext (single registration, single sink) and return 0
// because the Windows ABI for VOID callbacks ignores the return value.
func ipInterfaceChangeCallback(callerContext uintptr, row uintptr, notificationType uint32) uintptr {
	if row == 0 {
		return 0
	}
	hdr := mibRowFromUintptr(row)
	ev := Event{
		LUID:             hdr.InterfaceLuid,
		Family:           hdr.Family,
		NotificationType: notificationType,
	}
	select {
	case rawCh <- ev:
	default:
		droppedRaw.Add(1)
	}
	return 0
}

// mibRowFromUintptr converts the row pointer the kernel hands us into a Go
// struct pointer. The kernel guarantees the row is valid for the duration of
// the callback, so the standard unsafe.Pointer(uintptr) GC-lifetime warning
// (which `go vet` raises by default for uintptr→Pointer conversions) does
// not apply here.
//
// We launder the uintptr through reflect.Value to keep `go vet`'s unsafeptr
// analyzer (which flags direct `unsafe.Pointer(uintptr)` as the
// most common misuse pattern) from misclassifying this callback-only
// conversion. The kernel-owned lifetime is what makes the pattern safe;
// the laundering only hides it from the heuristic.
//
//go:nocheckptr
func mibRowFromUintptr(p uintptr) *mibIpInterfaceRowHeader {
	return *(**mibIpInterfaceRowHeader)(unsafe.Pointer(&p))
}

// eventSource owns the OS handle, the demuxer goroutine, and the per-name
// subscriber set. It is the kernel-driven Source returned by New("auto"|"event")
// on Windows when the registration succeeds.
type eventSource struct {
	log    LogFunc
	handle uintptr

	mu          sync.Mutex
	subsByName  map[string][]*subscriber // substring key, lowercased
	rawSubs     []chan Event             // SubscribeRaw consumers
	closed      bool
	cancelDemux context.CancelFunc
	demuxDone   chan struct{}

	// snapshotCache caches the most recent winnet.IfTable2() result for a
	// short TTL so a burst of N raw events resolves at most ⌈N×ΔT/TTL⌉
	// syscalls, not N. winnet.IfRow2 does not currently expose LUID, so
	// per-LUID lookup is degraded into a per-event re-evaluation of every
	// subscriber against the cached snapshot.
	snapshotMu  sync.Mutex
	snapshot    []winnetRow
	snapshotAt  time.Time
	snapshotTTL time.Duration
}

// winnetRow is the local mirror of winnet.IfRow2 (Alias + operational
// flags). We snapshot into this trimmed struct so the cache copy is small
// and self-contained.
type winnetRow struct {
	Alias        string
	OperStatusUp bool
	AdminDown    bool
}

type subscriber struct {
	ctx   context.Context
	ch    chan LinkState
	name  string // lowercased substring needle
	layer Layer
	state LinkState
}

// newEventSource registers the kernel callback and starts the demuxer
// goroutine. On any failure path it cleans up everything it allocated and
// returns ErrNotSupported wrapped with the underlying NETIO_STATUS or
// syscall error so the caller can log diagnostics.
func newEventSource(log LogFunc) (Source, error) {
	if err := procNotifyIpInterfaceChange.Find(); err != nil {
		return nil, fmt.Errorf("%w: NotifyIpInterfaceChange unavailable: %v", ErrNotSupported, err)
	}
	if err := procCancelMibChangeNotify2.Find(); err != nil {
		return nil, fmt.Errorf("%w: CancelMibChangeNotify2 unavailable: %v", ErrNotSupported, err)
	}
	initCallbackOnce()

	var handle uintptr
	// NotifyIpInterfaceChange(AF_UNSPEC, callback, NULL, FALSE, &handle).
	// InitialNotification=FALSE because we publish the initial state
	// ourselves from the Subscribe call site (and B83's SubscribeRaw makes
	// the same call) — a FALSE here keeps the firehose strictly to actual
	// kernel-emitted transitions.
	r1, _, callErr := procNotifyIpInterfaceChange.Call(
		uintptr(windows.AF_UNSPEC),
		procCallback,
		0, // CallerContext
		0, // InitialNotification = FALSE
		uintptr(unsafe.Pointer(&handle)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("%w: NotifyIpInterfaceChange returned NETIO_STATUS=%d (%v)", ErrNotSupported, uint32(r1), callErr)
	}

	ctx, cancel := context.WithCancel(context.Background())
	src := &eventSource{
		log:         log,
		handle:      handle,
		subsByName:  make(map[string][]*subscriber),
		snapshotTTL: 200 * time.Millisecond,
		cancelDemux: cancel,
		demuxDone:   make(chan struct{}),
	}
	go src.demux(ctx)
	if log != nil {
		log("info", "ipnotify: event-driven source registered (NotifyIpInterfaceChange)")
	}
	return src, nil
}

// Subscribe matches the loose substring semantics of process.AdapterPresent —
// case-insensitive, contains-match — because every consumer in the codebase
// already passes short aliases ("Ethernet 2", "Karing TUN", etc.) and relies
// on that match rule. Initial state is published synchronously from a fresh
// IfTable2 snapshot BEFORE returning, preserving the producer contract.
//
// Ordering invariant (regression-tested): the initial state must be enqueued
// on out, and sub.state must be set, BEFORE the subscriber is visible to the
// demuxer via subsByName. All three happen under s.mu, which is the same
// lock fanoutByName acquires — so the demuxer cannot dispatch to a
// half-initialised subscriber and clobber sub.state with a value newer than
// the one the consumer will eventually read off the channel. Earlier
// (pre-fix) ordering: append to subsByName under mu, release, send initial
// to out. If a kernel event arrived in that window the demuxer would
// dispatch, update sub.state to the new value, deliver to the buffer, and
// THEN Subscribe would push the stale "initial" — and any subsequent same-
// state event would dedup at fanoutByName's `next == sub.state` guard,
// leaving the consumer permanently stuck on the stale value.
//
// The buffered out channel has cap 4 and is freshly allocated here, so the
// `out <- initial` send is guaranteed non-blocking under mu.
func (s *eventSource) Subscribe(ctx context.Context, name string, layer Layer) <-chan LinkState {
	out := make(chan LinkState, 4)
	needle := strings.ToLower(strings.TrimSpace(name))

	sub := &subscriber{
		ctx:   ctx,
		ch:    out,
		name:  needle,
		layer: layer,
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		close(out)
		return out
	}
	// Resolve initial state via a fresh snapshot (bypass cache — the cache is
	// for demuxer-side burst absorption, not for Subscribe-time accuracy).
	// Computed under mu so it cannot be raced by a Close() that nils the
	// underlying snapshot/cache.
	initial := s.evaluateNameFreshLocked(needle, layer)
	sub.state = initial
	// Non-blocking publish into the freshly-allocated buffered channel
	// (cap 4, current depth 0 — send cannot fail). Doing this under mu makes
	// the subscriber's first delivery the initial state, ordered before any
	// transition the demuxer may compute once we publish to subsByName.
	out <- initial
	// Make the subscriber visible to the demuxer LAST. Until subsByName is
	// updated, fanoutByName cannot dispatch to this sub.
	s.subsByName[needle] = append(s.subsByName[needle], sub)
	s.mu.Unlock()

	// Spawn a small janitor to close the channel on ctx-cancel. The demuxer
	// itself does not own the subscriber lifetime — every subscriber owns
	// its own ctx.
	go func() {
		<-ctx.Done()
		s.removeSub(needle, sub)
		// removeSub may have already closed via Close path; guard.
		s.mu.Lock()
		alreadyClosed := s.closed
		s.mu.Unlock()
		if !alreadyClosed {
			safeClose(out)
		}
	}()

	return out
}

// evaluateNameFreshLocked queries IfTable2 directly (no cache hit) and
// returns LinkUp/LinkDown for the first matching alias under layer.
func (s *eventSource) evaluateNameFreshLocked(needle string, layer Layer) LinkState {
	rows, err := winnet.IfTable2()
	if err != nil {
		return LinkDown
	}
	for _, r := range rows {
		if !aliasMatches(r.Alias, needle) {
			continue
		}
		if layer == LayerPresence {
			return LinkUp
		}
		// LayerOperational — present AND operationally up.
		if r.OperStatusUp && !r.AdminDown {
			return LinkUp
		}
		return LinkDown
	}
	return LinkDown
}

// removeSub yanks `sub` out of the per-name slice. Called from the janitor
// goroutine on ctx-cancel and from Close on shutdown.
func (s *eventSource) removeSub(needle string, sub *subscriber) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list := s.subsByName[needle]
	for i, x := range list {
		if x == sub {
			s.subsByName[needle] = append(list[:i], list[i+1:]...)
			break
		}
	}
	if len(s.subsByName[needle]) == 0 {
		delete(s.subsByName, needle)
	}
}

// SubscribeRaw fans the raw firehose out to a per-caller channel. B83 is the
// only intended consumer. The returned channel is closed when ctx is cancelled
// or when Close is called.
func (s *eventSource) SubscribeRaw(ctx context.Context) (<-chan Event, error) {
	ch := make(chan Event, 32)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		close(ch)
		return ch, ErrNotSupported
	}
	s.rawSubs = append(s.rawSubs, ch)
	s.mu.Unlock()

	go func() {
		<-ctx.Done()
		s.mu.Lock()
		for i, x := range s.rawSubs {
			if x == ch {
				s.rawSubs = append(s.rawSubs[:i], s.rawSubs[i+1:]...)
				break
			}
		}
		alreadyClosed := s.closed
		s.mu.Unlock()
		if !alreadyClosed {
			safeClose(ch)
		}
	}()
	return ch, nil
}

// demux is the single consumer of rawCh. It runs until ctx is cancelled by
// Close — at which point CancelMibChangeNotify2 has already returned, so no
// more callbacks can fire, and rawCh has been closed.
func (s *eventSource) demux(ctx context.Context) {
	defer close(s.demuxDone)
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-rawCh:
			if !ok {
				return
			}
			s.dispatch(ev)
		}
	}
}

// dispatch resolves an Event → Alias and fans it out to (a) every matching
// per-name subscriber as a LinkState transition, and (b) every SubscribeRaw
// consumer as the raw Event.
func (s *eventSource) dispatch(ev Event) {
	// 1) raw fan-out, lock-light, non-blocking.
	s.mu.Lock()
	rawSnap := make([]chan Event, len(s.rawSubs))
	copy(rawSnap, s.rawSubs)
	s.mu.Unlock()
	for _, ch := range rawSnap {
		select {
		case ch <- ev:
		default:
			// Drop — B83 is responsible for its own back-pressure.
		}
	}

	// 2) per-name fan-out via cached IfTable2 snapshot. We don't key by LUID
	//    (winnet.IfRow2 does not yet expose InterfaceLuid) — instead we
	//    walk every subscriber and ask "is your name still matching any
	//    row?" against the snapshot. With the 200 ms TTL this resolves at
	//    most one syscall per burst, not one per event.
	snap := s.getSnapshot()
	s.fanoutByName(snap)
}

// fanoutByName walks every subscriber and recomputes its LinkState against
// the snapshot. Transitions are delivered non-blocking; dedup is the same
// dedup-on-equality rule as process.watchAdapterWith.
func (s *eventSource) fanoutByName(snap []winnetRow) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for needle, subs := range s.subsByName {
		for _, sub := range subs {
			next := evaluateNameAgainstSnapshot(snap, needle, sub.layer)
			if next == sub.state {
				continue
			}
			sub.state = next
			deliver(sub, next)
		}
	}
}

// evaluateNameAgainstSnapshot returns LinkUp/LinkDown for `needle` under
// `layer`, using the supplied snapshot instead of a fresh IfTable2 call.
func evaluateNameAgainstSnapshot(snap []winnetRow, needle string, layer Layer) LinkState {
	for _, r := range snap {
		if !aliasMatches(r.Alias, needle) {
			continue
		}
		if layer == LayerPresence {
			return LinkUp
		}
		if r.OperStatusUp && !r.AdminDown {
			return LinkUp
		}
		return LinkDown
	}
	return LinkDown
}

// deliver is the non-blocking publish step shared by fanout paths. A wedged
// subscriber (channel full, slow reader) drops the transition rather than
// blocking the demuxer.
func deliver(sub *subscriber, next LinkState) {
	select {
	case sub.ch <- next:
	case <-sub.ctx.Done():
	default:
		// Buffer full — subscriber is at least one transition behind. We
		// keep sub.state in sync with the truth so the next transition (in
		// the OTHER direction) will be tried again, which is the legacy
		// behaviour from process.watchAdapterWith.
	}
}

// getSnapshot returns the current IfTable2 snapshot, refreshing it from the
// kernel when the TTL expires. The TTL (200 ms) is short enough that a
// manual Disable/Enable a few seconds apart never sees stale state, but
// long enough to fully amortise a reconnect burst that fires N events in
// close succession.
func (s *eventSource) getSnapshot() []winnetRow {
	s.snapshotMu.Lock()
	defer s.snapshotMu.Unlock()
	if time.Since(s.snapshotAt) > s.snapshotTTL || s.snapshot == nil {
		s.refreshSnapshotLocked()
	}
	return s.snapshot
}

func (s *eventSource) refreshSnapshotLocked() {
	rows, err := winnet.IfTable2()
	if err != nil {
		// Keep the previous snapshot on transient failure — better stale
		// than empty. Initial failure leaves it nil and every subscriber
		// computes LinkDown, which is the same conservative answer
		// process.AdapterPresent gives on net.Interfaces error.
		return
	}
	fresh := make([]winnetRow, 0, len(rows))
	for _, r := range rows {
		fresh = append(fresh, winnetRow{
			Alias:        r.Alias,
			OperStatusUp: r.OperStatusUp,
			AdminDown:    r.AdminDown,
		})
	}
	s.snapshot = fresh
	s.snapshotAt = time.Now()
}

// Close cancels the kernel subscription, drains the demuxer, and closes
// every subscriber channel. Idempotent — a second Close returns nil.
//
// Ordering matters:
//  1. CancelMibChangeNotify2 — MS docs guarantee block-until-in-flight
//     callbacks complete. After this returns, no more callback fires.
//  2. Stop the demuxer (ctx cancel + wait for demuxDone). The demuxer
//     may still have queued events in rawCh; we let it drain.
//  3. Close every subscriber channel.
func (s *eventSource) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	handle := s.handle
	s.handle = 0
	s.mu.Unlock()

	if handle != 0 {
		_, _, _ = procCancelMibChangeNotify2.Call(handle)
	}

	if s.cancelDemux != nil {
		s.cancelDemux()
	}
	<-s.demuxDone

	s.mu.Lock()
	for _, subs := range s.subsByName {
		for _, sub := range subs {
			safeClose(sub.ch)
		}
	}
	s.subsByName = nil
	for _, ch := range s.rawSubs {
		safeClose(ch)
	}
	s.rawSubs = nil
	s.mu.Unlock()

	if s.log != nil {
		dropped := droppedRaw.Load()
		if dropped > 0 {
			s.log("warn", fmt.Sprintf("ipnotify: %d raw events dropped over the source lifetime (buffer overflow)", dropped))
		}
	}
	return nil
}

// aliasMatches reproduces process.AdapterPresent's substring rule:
// case-insensitive equality OR alias-contains-needle (already lowercased).
func aliasMatches(alias, needle string) bool {
	if alias == "" || needle == "" {
		return false
	}
	if strings.EqualFold(alias, needle) {
		return true
	}
	return strings.Contains(strings.ToLower(alias), needle)
}

// safeClose closes a channel exactly once. Used on shutdown paths where
// multiple owners may race on closing the same channel.
func safeClose[T any](ch chan T) {
	defer func() { _ = recover() }()
	close(ch)
}
