package process

import (
	"fmt"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
)

func egressFailureLine(host string) string {
	return fmt.Sprintf("ERROR[0100] [1234 1ms] dns: exchange failed for %s. IN A: dial tcp 127.0.0.1:3067: connectex: i/o timeout", host)
}

func snapshotsOf(bus *events.Bus, kind events.Kind) []events.Event {
	var out []events.Event
	for {
		select {
		case e := <-bus.Events:
			if e.Kind == kind {
				out = append(out, e)
			}
		default:
			return out
		}
	}
}

// An outage brings hundreds of failure lines a second. Each used to rebuild the
// snapshot of every remembered host and offer it to a queue the alerts share.
func TestEgressFailureSnapshotsArePaced(t *testing.T) {
	bus := events.NewBus()
	ctx := &logFilterContext{bus: bus, source: events.SrcSingBox}
	f := newEgressFailureTallyLogFilter(nil)
	t0 := time.Date(2026, 6, 30, 11, 0, 0, 0, time.UTC)

	const n = 50
	for i := 0; i < n; i++ { // all within half of the interval
		f.Handle(ctx, egressFailureLine(fmt.Sprintf("h%d.example.com", i)), t0.Add(time.Duration(i)*snapshotMinInterval/(2*n)))
	}
	got := snapshotsOf(bus, events.EgressFailureChecked)
	if len(got) != 1 {
		t.Fatalf("%d failures within half an interval sent %d snapshots, want only the first", n, len(got))
	}

	f.sendPending(ctx, t0.Add(snapshotMinInterval), false)
	got = snapshotsOf(bus, events.EgressFailureChecked)
	if len(got) != 1 || len(got[0].EgressFailures) != n {
		t.Fatalf("after the interval: %d snapshots, want one with all %d hosts", len(got), n)
	}
	f.sendPending(ctx, t0.Add(3*snapshotMinInterval), false)
	if extra := snapshotsOf(bus, events.EgressFailureChecked); len(extra) != 0 {
		t.Fatalf("an unchanged tally was sent again: %d", len(extra))
	}

	// The process ends before the interval does: nothing may stay behind.
	f.Handle(ctx, egressFailureLine("last.example.com"), t0.Add(3*snapshotMinInterval))
	snapshotsOf(bus, events.EgressFailureChecked)
	f.Handle(ctx, egressFailureLine("last.example.com"), t0.Add(3*snapshotMinInterval+time.Millisecond))
	f.sendPending(ctx, t0.Add(3*snapshotMinInterval+2*time.Millisecond), true)
	got = snapshotsOf(bus, events.EgressFailureChecked)
	if len(got) != 1 {
		t.Fatalf("the end of the pipe sent %d snapshots, want the pending one", len(got))
	}
}

// A page that fails to load gives a burst of lines and then silence. What the
// interval held back must arrive without another line, also after a full queue.
func TestSnapshotOfABurstArrivesWithoutAnotherLine(t *testing.T) {
	bus := events.NewBus()
	p := newLogFilterPipeline(RunnerSpec{Source: events.SrcSingBox}, bus, zerolog.Nop(), func() bool { return false }, nil)
	for len(bus.Events) < cap(bus.Events) {
		bus.Events <- events.Event{Kind: events.ProbeChecked}
	}
	const n = 5
	for i := 0; i < n; i++ {
		p.Handle(egressFailureLine(fmt.Sprintf("h%d.example.com", i)), events.LvlError, time.Now())
	}
	snapshotsOf(bus, events.EgressFailureChecked) // the reader catches up
	deadline := time.After(10 * snapshotMinInterval)
	for {
		select {
		case e := <-bus.Events:
			if e.Kind == events.EgressFailureChecked && len(e.EgressFailures) == n {
				p.Flush(time.Now())
				return
			}
		case <-deadline:
			t.Fatal("the burst never reached the panel")
		}
	}
}

// Random names (a resolver storm, a scanner) must not grow the tally without
// limit; the hosts that still fail stay in it.
func TestEgressFailureTallyIsBounded(t *testing.T) {
	bus := events.NewBus()
	ctx := &logFilterContext{bus: bus, source: events.SrcSingBox}
	f := newEgressFailureTallyLogFilter(nil)
	now := time.Date(2026, 6, 30, 11, 0, 0, 0, time.UTC)
	for i := 0; i < 3*maxEgressFailureHosts; i++ {
		now = now.Add(time.Millisecond)
		f.Handle(ctx, egressFailureLine(fmt.Sprintf("r%d.example.com", i)), now)
		now = now.Add(time.Millisecond)
		f.Handle(ctx, egressFailureLine("steady.example.com"), now)
	}
	if len(f.tally) > maxEgressFailureHosts {
		t.Fatalf("the tally holds %d hosts, want at most %d", len(f.tally), maxEgressFailureHosts)
	}
	if e := f.tally["steady.example.com"]; e == nil || e.count != 3*maxEgressFailureHosts {
		t.Errorf("the host that fails all the time was evicted: %+v", e)
	}
}

func TestHandshakeSnapshotsArePaced(t *testing.T) {
	bus := events.NewBus()
	ctx := &logFilterContext{bus: bus, source: events.SrcSingBox}
	f := newMalformedInboundLogFilter(nil)
	t0 := time.Date(2026, 6, 30, 11, 0, 0, 0, time.UTC)
	const n = 20
	for i := 0; i < n; i++ {
		msg := fmt.Sprintf(`ERROR[0100] [1 0ms] inbound/http[http-bridge]: process connection from 127.0.0.1:%d: malformed HTTP request "\x05\x01\x00"`, 50000+i)
		f.Handle(ctx, msg, t0.Add(time.Duration(i)*time.Millisecond))
	}
	if got := snapshotsOf(bus, events.ProxyHandshakeChecked); len(got) != 1 {
		t.Fatalf("%d mismatches in %d ms sent %d snapshots, want only the first", n, n, len(got))
	}
	f.sendPending(ctx, t0.Add(snapshotMinInterval), false)
	got := snapshotsOf(bus, events.ProxyHandshakeChecked)
	if len(got) != 1 || len(got[0].HandshakeMismatches) != 1 || got[0].HandshakeMismatches[0].Count != n {
		t.Fatalf("after the interval: %+v, want one snapshot counting %d", got, n)
	}
}

func BenchmarkEgressFailureStorm(b *testing.B) {
	bus := events.NewBus()
	ctx := &logFilterContext{bus: bus, source: events.SrcSingBox}
	f := newEgressFailureTallyLogFilter(nil)
	now := time.Date(2026, 6, 30, 11, 0, 0, 0, time.UTC)
	lines := make([]string, 1000)
	for i := range lines {
		lines[i] = egressFailureLine(fmt.Sprintf("h%d.example.com", i))
		f.Handle(ctx, lines[i], now)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		now = now.Add(3 * time.Millisecond) // ~300 lines/s, the measured storm rate
		f.Handle(ctx, lines[i%len(lines)], now)
	}
}
