package uplink

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"singbox-watchdog/internal/winnet"
)

var (
	wifi   = winnet.IfRow2{Alias: "Wi-Fi", IfIndex: 23, IfType: 71, OperStatusUp: true}
	tun    = winnet.IfRow2{Alias: "singbox-master-tun", IfIndex: 67, IfType: 53, OperStatusUp: true}
	cisco  = winnet.IfRow2{Alias: "Ethernet 2", IfIndex: 5, IfType: 6, OperStatusUp: true}
	gwWiFi = netip.MustParseAddr("172.20.10.1")
)

func defaultRoute(ifIndex uint32, gw string, metric uint32) winnet.Route {
	return winnet.Route{DestinationPrefix: "0.0.0.0/0", NextHop: netip.MustParseAddr(gw), InterfaceIndex: ifIndex, RouteMetric: metric}
}

func TestFindLink(t *testing.T) {
	excl := []string{"singbox-master-tun", "Ethernet 2"}
	cases := []struct {
		name   string
		rows   []winnet.IfRow2
		routes []winnet.Route
		want   string // alias, "" = no link
	}{
		{"wifi default route", []winnet.IfRow2{wifi, tun}, []winnet.Route{defaultRoute(23, "172.20.10.1", 0)}, "Wi-Fi"},
		{"no default route", []winnet.IfRow2{wifi}, []winnet.Route{{DestinationPrefix: "172.20.10.0/28", InterfaceIndex: 23}}, ""},
		{"on-link default (no gateway)", []winnet.IfRow2{wifi}, []winnet.Route{defaultRoute(23, "0.0.0.0", 0)}, ""},
		{"interface down", []winnet.IfRow2{{Alias: "Wi-Fi", IfIndex: 23, IfType: 71}}, []winnet.Route{defaultRoute(23, "172.20.10.1", 0)}, ""},
		{"admin down", []winnet.IfRow2{{Alias: "Wi-Fi", IfIndex: 23, IfType: 71, OperStatusUp: true, AdminDown: true}}, []winnet.Route{defaultRoute(23, "172.20.10.1", 0)}, ""},
		{"only the TUN", []winnet.IfRow2{tun}, []winnet.Route{defaultRoute(67, "172.19.0.1", 0)}, ""},
		{"only an excluded VPN adapter", []winnet.IfRow2{cisco}, []winnet.Route{defaultRoute(5, "198.51.100.1", 0)}, ""},
		{"prop-virtual not configured anywhere", []winnet.IfRow2{{Alias: "Yggdrasil", IfIndex: 57, IfType: 53, OperStatusUp: true}}, []winnet.Route{defaultRoute(57, "10.0.0.1", 0)}, ""},
		{"exclusion is exact, not substring", []winnet.IfRow2{{Alias: "Ethernet 20", IfIndex: 8, IfType: 6, OperStatusUp: true}}, []winnet.Route{defaultRoute(8, "192.168.1.1", 0)}, "Ethernet 20"},
		{"lowest metric wins", []winnet.IfRow2{wifi, {Alias: "Ethernet", IfIndex: 9, IfType: 6, OperStatusUp: true}},
			[]winnet.Route{defaultRoute(23, "172.20.10.1", 50), defaultRoute(9, "192.168.0.1", 10)}, "Ethernet"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := FindLink(tc.rows, tc.routes, excl)
			if got.Alias != tc.want || got.Present != (tc.want != "") {
				t.Fatalf("FindLink = %+v, want alias %q", got, tc.want)
			}
		})
	}
}

// fakeNet is a scripted host: link up/down and whether the probe reaches.
type fakeNet struct {
	mu        sync.Mutex
	linkUp    bool
	reach     error // nil = reached
	dials     int
	changes   []Verdict
	logs      []string
	nowOffset time.Duration
}

func (f *fakeNet) options(mode Mode) Options {
	base := time.Unix(1_800_000_000, 0)
	return Options{
		Mode:    mode,
		Exclude: []string{"singbox-master-tun"},
		Tables: func() ([]winnet.IfRow2, []winnet.Route, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if !f.linkUp {
				return []winnet.IfRow2{wifi, tun}, nil, nil
			}
			return []winnet.IfRow2{wifi, tun}, []winnet.Route{{DestinationPrefix: "0.0.0.0/0", NextHop: gwWiFi, InterfaceIndex: 23}}, nil
		},
		Dial: func(context.Context, uint32, string, time.Duration) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.dials++
			return f.reach
		},
		Log:      func(_, msg string) { f.mu.Lock(); f.logs = append(f.logs, msg); f.mu.Unlock() },
		OnChange: func(v Verdict) { f.mu.Lock(); f.changes = append(f.changes, v); f.mu.Unlock() },
		Now:      func() time.Time { f.mu.Lock(); defer f.mu.Unlock(); return base.Add(f.nowOffset) },
	}
}

func (f *fakeNet) set(link bool, reach error) {
	f.mu.Lock()
	f.linkUp, f.reach = link, reach
	f.mu.Unlock()
}

var errNoAnswer = errors.New("i/o timeout")

func TestMonitor_LinkLossActsInLinkMode(t *testing.T) {
	f := &fakeNet{}
	f.set(true, nil)
	m := New(f.options(ModeLink))
	ctx := context.Background()
	m.evaluate(ctx, true)
	if v := m.Verdict(); !v.Online || m.Offline() {
		t.Fatalf("start: %+v", v)
	}
	changed := m.Changed()

	f.set(false, nil)
	m.evaluate(ctx, true)
	v := m.Verdict()
	if v.Online || v.Cause != CauseNoUplink || !v.Acting || !m.Offline() {
		t.Fatalf("link lost: %+v", v)
	}
	select {
	case <-changed:
	default:
		t.Fatal("Changed() not closed on the transition")
	}
	dialsWhileDown := f.dials
	m.evaluate(ctx, false)
	if f.dials != dialsWhileDown {
		t.Fatal("probed while there is no link to probe through")
	}

	f.set(true, nil)
	m.evaluate(ctx, false) // a tick, not an event: offline state must still probe at once
	if v := m.Verdict(); !v.Online || m.Offline() {
		t.Fatalf("link back: %+v", v)
	}
	if len(f.changes) != 3 { // online (first), offline, online
		t.Fatalf("OnChange calls = %d, want 3", len(f.changes))
	}
}

func TestMonitor_UnreachableNeedsTwoRoundsAndActsOnlyInFull(t *testing.T) {
	for _, tc := range []struct {
		mode   Mode
		acting bool
	}{{ModeLink, false}, {ModeFull, true}, {ModeObserve, false}} {
		t.Run(string(tc.mode), func(t *testing.T) {
			f := &fakeNet{}
			f.set(true, nil)
			m := New(f.options(tc.mode))
			ctx := context.Background()
			m.evaluate(ctx, true)

			f.set(true, errNoAnswer)
			m.evaluate(ctx, true)
			if !m.Verdict().Online {
				t.Fatal("one failed round already called it offline")
			}
			m.evaluate(ctx, false) // confirm round is due regardless of the probe cadence
			v := m.Verdict()
			if v.Online || v.Cause != CauseUnreachable || v.Acting != tc.acting || m.Offline() != tc.acting {
				t.Fatalf("after two rounds: %+v (want acting=%v)", v, tc.acting)
			}

			f.set(true, nil)
			m.evaluate(ctx, false)
			if !m.Verdict().Online {
				t.Fatal("did not recover on the first answered round")
			}
		})
	}
}

func TestMonitor_ObserveNeverActsButLogs(t *testing.T) {
	f := &fakeNet{}
	f.set(true, nil)
	m := New(f.options(ModeObserve))
	m.evaluate(context.Background(), true)
	f.set(false, nil)
	m.evaluate(context.Background(), true)
	if m.Offline() || m.Verdict().Online {
		t.Fatalf("observe: offline verdict must exist but not act: %+v", m.Verdict())
	}
	last := f.logs[len(f.logs)-1]
	if want := "nothing paused"; !strings.Contains(last, want) {
		t.Fatalf("observe log %q lacks %q", last, want)
	}
}

func TestMonitor_UnsupportedProbeFallsBackToLink(t *testing.T) {
	f := &fakeNet{}
	f.set(true, ErrProbeUnsupported)
	m := New(f.options(ModeFull))
	for i := 0; i < 3; i++ {
		m.evaluate(context.Background(), true)
	}
	if !m.Verdict().Online {
		t.Fatalf("a probe that cannot run must not declare the host offline: %+v", m.Verdict())
	}
}

func TestMonitor_OnlineProbeCadence(t *testing.T) {
	f := &fakeNet{}
	f.set(true, nil)
	m := New(f.options(ModeLink))
	m.evaluate(context.Background(), true)
	d := f.dials
	m.evaluate(context.Background(), false) // safety tick inside the probe cadence
	if f.dials != d {
		t.Fatal("online tick probed before probeOnlineEvery elapsed")
	}
	f.mu.Lock()
	f.nowOffset = probeOnlineEvery
	f.mu.Unlock()
	m.evaluate(context.Background(), false)
	if f.dials == d {
		t.Fatal("online tick did not probe after probeOnlineEvery")
	}
}

func TestMonitor_RunReactsToAdapterEvents(t *testing.T) {
	f := &fakeNet{}
	f.set(true, nil)
	opts := f.options(ModeLink)
	events := make(chan struct{}, 8)
	opts.Events = func(context.Context) (<-chan struct{}, error) { return events, nil }
	opts.Now = time.Now
	m := New(opts)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()

	waitFor(t, func() bool { return m.Verdict().Online && !m.Verdict().Since.IsZero() })
	changed := m.Changed()
	f.set(false, nil)
	for i := 0; i < 5; i++ { // a burst of notifications
		events <- struct{}{}
	}
	select {
	case <-changed:
	case <-time.After(3 * time.Second):
		t.Fatal("adapter events did not trigger a re-evaluation")
	}
	if !m.Offline() {
		t.Fatalf("after link loss: %+v", m.Verdict())
	}
	cancel()
	<-done
}

func TestMonitor_ModeOffNeverRuns(t *testing.T) {
	f := &fakeNet{}
	f.set(false, nil)
	m := New(f.options(ModeOff))
	m.Run(context.Background()) // returns at once
	if !m.Verdict().Online || m.Offline() {
		t.Fatalf("off: %+v", m.Verdict())
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not reached")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
