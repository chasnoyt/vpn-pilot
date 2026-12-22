package orchestrator

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

type fakeUplink struct {
	mu      sync.Mutex
	offline bool
	since   time.Time
	ch      chan struct{}
}

func newFakeUplink() *fakeUplink { return &fakeUplink{ch: make(chan struct{})} }

func (f *fakeUplink) Offline() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.offline
}

func (f *fakeUplink) Changed() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ch
}

func (f *fakeUplink) Describe() (bool, time.Time, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.offline, f.since, "no adapter with an IPv4 default gateway"
}

func (f *fakeUplink) set(offline bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.offline, f.since = offline, time.Date(2026, 10, 2, 13, 48, 6, 0, time.Local)
	close(f.ch)
	f.ch = make(chan struct{})
}

func TestUplinkWatch_ResumedOnlyOnOfflineToOnline(t *testing.T) {
	o := &Orchestrator{}
	gate := newFakeUplink()
	o.SetUplinkGate(gate)
	uw := o.newUplinkWatch()

	ch := uw.arm()
	gate.set(true)
	<-ch
	if uw.resumed() {
		t.Fatal("online -> offline reported as resumed")
	}
	ch = uw.arm()
	gate.set(false)
	<-ch
	if !uw.resumed() {
		t.Fatal("offline -> online not reported as resumed")
	}

	// No gate: never offline, change channel never fires.
	bare := (&Orchestrator{}).newUplinkWatch()
	if bare.arm() != nil || bare.resumed() {
		t.Fatal("gate-less watch must be inert")
	}
}

func TestUplinkAlerts_RaiseAndClearOneChip(t *testing.T) {
	bus := events.NewBus()
	o := New(&config.Config{}, bus, events.NewCommands(), zerolog.Nop())
	gate := newFakeUplink()
	o.SetUplinkGate(gate)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o.startUplinkAlerts(ctx)

	next := func() events.ConfigFinding {
		t.Helper()
		select {
		case ev := <-bus.Events:
			if ev.Kind != events.RuntimeAlert {
				t.Fatalf("event kind %v", ev.Kind)
			}
			return ev.RuntimeAlert
		case <-time.After(2 * time.Second):
			t.Fatal("no uplink alert event")
		}
		return events.ConfigFinding{}
	}

	gate.set(true)
	raised := next()
	if raised.Field != events.FieldUplinkOffline || raised.Level != events.SevWarn ||
		!strings.Contains(raised.Message, "13:48:06") || !strings.Contains(raised.Message, "paused") {
		t.Fatalf("raise = %#v", raised)
	}
	gate.set(false)
	cleared := next()
	if cleared.Field != events.FieldUplinkOffline || cleared.Level != events.SevInfo {
		t.Fatalf("clear = %#v", cleared)
	}
}
