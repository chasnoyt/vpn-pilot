// Package uplink answers one question for the supervisor: does this host have
// an internet uplink right now? When it does not, work that cannot succeed —
// run_by=cli reconnect attempts (a shell, WMI queries and an AMSI scan each),
// network probes, tunnel-health DNS probes — is paused instead of retried into
// the void, and resumes the moment the uplink returns.
//
// Motivation (2026-10-02): a Wi-Fi drop of 3.5 minutes produced 11 CLI
// reconnect spawns, AnyConnect re-establish loops, tunnel-health PowerShell
// probes and a 100x sing-box error burst; the supervisor and the WMI provider
// pinned several cores while nothing could possibly connect.
//
// Two layers, deliberately unequal:
//
//   - Link (OS state, certain): an IPv4 default route with a real gateway on
//     an interface that is up and is neither the sing-box TUN, a configured
//     VPN client adapter, a virtual tunnel (IF_TYPE_PROP_VIRTUAL) nor
//     loopback. Re-evaluated on every adapter event plus a safety tick.
//     Missing = CauseNoUplink. A false "online" here is harmless (status quo);
//     the exclusions are therefore exact-alias only, never substring.
//   - Reach (active probe): with a link present, a TCP connect to a few public
//     anycast addresses with the socket pinned to that interface
//     (IP_UNICAST_IF, so it leaves through the uplink and not into the TUN,
//     where sing-box would answer for anything). Two failed rounds in a row =
//     CauseUnreachable.
//
// Mode decides which verdict pauses work (Verdict.Acting); every verdict is
// logged regardless, so "observe" and the probe layer under "link" can be
// judged from the log before they are trusted.
package uplink

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/winnet"
)

// Mode mirrors config.Supervisor.OfflineGate.
type Mode string

const (
	ModeOff     Mode = "off"
	ModeObserve Mode = "observe"
	ModeLink    Mode = "link"
	ModeFull    Mode = "full"
)

// Cause names why the host is offline.
type Cause string

const (
	CauseNoUplink    Cause = "no-uplink"
	CauseUnreachable Cause = "unreachable"
)

// Verdict is the current answer.
type Verdict struct {
	Online bool
	Cause  Cause     // empty when Online
	Since  time.Time // when this Online/Cause pair started
	Detail string    // human description: uplink alias and gateway, or what is missing
	// Acting reports whether the configured mode pauses work for this verdict.
	Acting bool
}

// Link is the link-layer answer: the interface carrying the IPv4 default route.
type Link struct {
	Present bool
	Alias   string
	IfIndex uint32
	Gateway netip.Addr
}

const (
	ifTypeSoftwareLoopback = 24
	ifTypePropVirtual      = 53 // TAP, Wintun, WireGuard tunnels
)

// FindLink picks the interface that carries a usable IPv4 default route.
// excluded holds adapter aliases that never count as an uplink (exact,
// case-insensitive): the sing-box TUN and the configured client adapters.
func FindLink(rows []winnet.IfRow2, routes []winnet.Route, excluded []string) Link {
	byIndex := make(map[uint32]winnet.IfRow2, len(rows))
	for _, r := range rows {
		byIndex[r.IfIndex] = r
	}
	var best Link
	var bestMetric uint32
	for _, rt := range routes {
		if rt.DestinationPrefix != "0.0.0.0/0" || !rt.NextHop.IsValid() || !rt.NextHop.Is4() || rt.NextHop.IsUnspecified() {
			continue
		}
		row, ok := byIndex[rt.InterfaceIndex]
		if !ok || !row.OperStatusUp || row.AdminDown {
			continue
		}
		if row.IfType == ifTypeSoftwareLoopback || row.IfType == ifTypePropVirtual || aliasExcluded(row.Alias, excluded) {
			continue
		}
		if !best.Present || rt.RouteMetric < bestMetric {
			best = Link{Present: true, Alias: row.Alias, IfIndex: row.IfIndex, Gateway: rt.NextHop}
			bestMetric = rt.RouteMetric
		}
	}
	return best
}

func aliasExcluded(alias string, excluded []string) bool {
	for _, e := range excluded {
		if e = strings.TrimSpace(e); e != "" && strings.EqualFold(alias, e) {
			return true
		}
	}
	return false
}

// DefaultTargets are anycast TCP endpoints that answer 443 worldwide.
var DefaultTargets = []string{"1.1.1.1:443", "8.8.8.8:443", "9.9.9.9:443"}

const (
	eventDebounce     = 300 * time.Millisecond
	tickOnline        = 15 * time.Second // link re-check while online
	probeOnlineEvery  = time.Minute      // reach re-check while online
	tickOffline       = 3 * time.Second  // link + reach while offline: recovery latency
	confirmRetry      = 2 * time.Second  // second round after a first failure
	unreachableRounds = 2
	probeTimeout      = 2 * time.Second
)

// Options configures a Monitor. Nil seams select the production behaviour.
type Options struct {
	Mode     Mode
	Exclude  []string // aliases that never count as uplink
	Targets  []string // host:port; empty = DefaultTargets
	Log      func(level, msg string)
	OnChange func(Verdict)

	// Tables returns the interface and route tables (winnet in production).
	Tables func() ([]winnet.IfRow2, []winnet.Route, error)
	// Dial connects to target through ifIndex and closes; nil error = reached.
	// ErrProbeUnsupported means the probe could not run at all.
	Dial func(ctx context.Context, ifIndex uint32, target string, timeout time.Duration) error
	// Events delivers a signal per adapter change notification.
	Events func(ctx context.Context) (<-chan struct{}, error)
	Now    func() time.Time
}

// Monitor keeps the verdict current. Its zero state reports online.
type Monitor struct {
	opts Options

	mu        sync.Mutex
	verdict   Verdict
	changed   chan struct{}
	published bool // the first evaluation counts as a transition

	// run-loop state (single goroutine)
	failedRounds int
	lastProbe    time.Time
	link         Link
}

// New builds a Monitor. ModeOff yields a Monitor that never leaves "online".
func New(opts Options) *Monitor {
	if opts.Tables == nil {
		opts.Tables = func() ([]winnet.IfRow2, []winnet.Route, error) {
			rows, err := winnet.IfTable2()
			if err != nil {
				return nil, nil, err
			}
			routes, err := winnet.IPForwardTable()
			return rows, routes, err
		}
	}
	if opts.Dial == nil {
		opts.Dial = dialPinned
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if len(opts.Targets) == 0 {
		opts.Targets = DefaultTargets
	}
	if opts.Log == nil {
		opts.Log = func(string, string) {}
	}
	return &Monitor{opts: opts, verdict: Verdict{Online: true}, changed: make(chan struct{})}
}

// Offline reports whether work should pause now (the verdict is offline and
// the mode acts on it).
func (m *Monitor) Offline() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.verdict.Acting
}

// Verdict returns the current verdict.
func (m *Monitor) Verdict() Verdict {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.verdict
}

// Describe reports the verdict for display: offline regardless of mode, since
// when, and what is missing (or which uplink carries traffic).
func (m *Monitor) Describe() (offline bool, since time.Time, detail string) {
	v := m.Verdict()
	return !v.Online, v.Since, v.Detail
}

// Changed returns a channel closed at the next verdict change. Take it before
// reading Offline to never miss a transition.
func (m *Monitor) Changed() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changed
}

// Run evaluates until ctx is cancelled. It returns at once in ModeOff.
func (m *Monitor) Run(ctx context.Context) {
	if m.opts.Mode == ModeOff {
		return
	}
	var events <-chan struct{}
	if m.opts.Events != nil {
		if ch, err := m.opts.Events(ctx); err == nil {
			events = ch
		} else {
			m.opts.Log("info", fmt.Sprintf("uplink: adapter events unavailable (%v) — polling every %s", err, tickOffline))
		}
	}
	m.evaluate(ctx, true)

	// The first event of a burst arms the debounce; later events inside the
	// window ride along, so a notification storm costs one evaluation per
	// eventDebounce and never starves the safety tick.
	debounce := time.NewTimer(time.Hour)
	debounce.Stop()
	defer debounce.Stop()
	debouncing := false
	tick := time.NewTimer(m.nextWait())
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			if !debouncing {
				debouncing = true
				debounce.Reset(eventDebounce)
			}
		case <-debounce.C:
			debouncing = false
			m.evaluate(ctx, true)
			tick.Reset(m.nextWait())
		case <-tick.C:
			m.evaluate(ctx, false)
			tick.Reset(m.nextWait())
		}
	}
}

// nextWait is the safety-tick period for the current state.
func (m *Monitor) nextWait() time.Duration {
	switch {
	case !m.Verdict().Online:
		return tickOffline
	case m.failedRounds > 0:
		return confirmRetry
	}
	return tickOnline
}

// evaluate runs the link check and, when due, a reach round, then publishes.
// forceProbe is set for adapter events: something changed, look now.
func (m *Monitor) evaluate(ctx context.Context, forceProbe bool) {
	rows, routes, err := m.opts.Tables()
	if err != nil {
		return // no verdict beats a guessed one
	}
	link := FindLink(rows, routes, m.opts.Exclude)
	prevLink := m.link
	m.link = link
	now := m.opts.Now()
	if !link.Present {
		m.failedRounds = 0
		detail := "no adapter with an IPv4 default gateway"
		if prevLink.Present {
			detail += " (" + prevLink.Alias + " lost it)"
		}
		m.publish(Verdict{Online: false, Cause: CauseNoUplink, Detail: detail}, now)
		return
	}
	cur := m.Verdict()
	due := forceProbe || m.failedRounds > 0 || !cur.Online ||
		prevLink.IfIndex != link.IfIndex || now.Sub(m.lastProbe) >= probeOnlineEvery
	if !due {
		if cur.Online {
			m.publish(Verdict{Online: true, Detail: describeLink(link)}, now) // refresh detail, no event
		}
		return
	}
	reached, ran := m.probeRound(ctx, link)
	m.lastProbe = now
	if !ran {
		// The probe itself cannot run here: judge on the link alone.
		m.failedRounds = 0
		m.publish(Verdict{Online: true, Detail: describeLink(link)}, now)
		return
	}
	if reached {
		m.failedRounds = 0
		m.publish(Verdict{Online: true, Detail: describeLink(link)}, now)
		return
	}
	m.failedRounds++
	if m.failedRounds < unreachableRounds && cur.Online {
		return // confirm before calling it
	}
	m.publish(Verdict{Online: false, Cause: CauseUnreachable,
		Detail: fmt.Sprintf("%s is up, but %s answer nothing through it", describeLink(link), strings.Join(m.opts.Targets, ", "))}, now)
}

func describeLink(l Link) string {
	return fmt.Sprintf("%q via %s", l.Alias, l.Gateway)
}

// probeRound dials every target in parallel; any answer is enough.
func (m *Monitor) probeRound(ctx context.Context, link Link) (reached, ran bool) {
	type result struct{ err error }
	results := make(chan result, len(m.opts.Targets))
	rctx, cancel := context.WithTimeout(ctx, probeTimeout+time.Second)
	defer cancel()
	for _, t := range m.opts.Targets {
		go func(target string) {
			results <- result{m.opts.Dial(rctx, link.IfIndex, target, probeTimeout)}
		}(t)
	}
	unsupported := 0
	for range m.opts.Targets {
		r := <-results
		switch {
		case r.err == nil:
			return true, true
		case errors.Is(r.err, ErrProbeUnsupported):
			unsupported++
		}
	}
	return false, unsupported < len(m.opts.Targets)
}

// publish stores v and, when Online/Cause changed, wakes waiters, logs and
// calls OnChange. A detail-only change is stored silently.
func (m *Monitor) publish(v Verdict, now time.Time) {
	v.Acting = actingFor(m.opts.Mode, v)
	m.mu.Lock()
	prev := m.verdict
	transition := !m.published || prev.Online != v.Online || prev.Cause != v.Cause
	m.published = true
	if transition {
		v.Since = now
	} else {
		v.Since = prev.Since
	}
	m.verdict = v
	var wake chan struct{}
	if transition {
		wake = m.changed
		m.changed = make(chan struct{})
	}
	m.mu.Unlock()
	if !transition {
		return
	}
	close(wake)
	m.logTransition(prev, v, now)
	if m.opts.OnChange != nil {
		m.opts.OnChange(v)
	}
}

func actingFor(mode Mode, v Verdict) bool {
	if v.Online {
		return false
	}
	switch mode {
	case ModeFull:
		return true
	case ModeLink:
		return v.Cause == CauseNoUplink
	}
	return false
}

func (m *Monitor) logTransition(prev, v Verdict, now time.Time) {
	if v.Online {
		if prev.Since.IsZero() {
			m.opts.Log("info", "uplink: online — "+v.Detail)
			return
		}
		m.opts.Log("info", fmt.Sprintf("uplink: online again after %s offline — %s; paused work resumes now",
			now.Sub(prev.Since).Round(time.Second), v.Detail))
		return
	}
	if v.Acting {
		m.opts.Log("warn", fmt.Sprintf("uplink: OFFLINE (%s) — %s; CLI reconnects and network probes pause until it returns",
			v.Cause, v.Detail))
		return
	}
	m.opts.Log("warn", fmt.Sprintf("uplink: offline (%s) — %s; offline_gate=%s: nothing paused (would pause CLI reconnects and network probes)",
		v.Cause, v.Detail, m.opts.Mode))
}
