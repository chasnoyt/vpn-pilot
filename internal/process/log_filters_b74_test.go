package process

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

// The live line from 2026-07-02 12:38:42 (boot noise, B74), ANSI included.
const b74LiveLine = "\x1b[31mERROR\x1b[0m[0026] [\x1b[38;5;51m1066763043\x1b[0m 1ms] " +
	"connection: open outbound connection: dial tcp 127.0.0.1:53: connectex: No connection could be made because the target machine actively refused it."

func TestDeadLoopbackDNS_FirstOccurrenceRewordedToInfo(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	f := newDeadLoopbackDNSLogFilter()
	now := time.Now()

	if act := f.Handle(ctx, b74LiveLine, now); act != logFilterDrop {
		t.Fatalf("Handle = %v, want logFilterDrop (raw ERROR replaced)", act)
	}
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlInfo {
			t.Errorf("reworded level = %v, want INFO (harmless boot noise)", got.Level)
		}
		for _, want := range []string{"127.0.0.1:53", "UDP only", "B74"} {
			if !strings.Contains(got.Msg, want) {
				t.Errorf("reworded message missing %q: %q", want, got.Msg)
			}
		}
	default:
		t.Fatal("expected the reworded INFO on bus.Logs")
	}
}

func TestDeadLoopbackDNS_RepeatsAggregated(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	f := newDeadLoopbackDNSLogFilter()
	now := time.Now()

	f.Handle(ctx, b74LiveLine, now)
	<-bus.Logs // drain the first reword
	for i := 0; i < 3; i++ {
		if act := f.Handle(ctx, b74LiveLine, now.Add(time.Second)); act != logFilterDrop {
			t.Fatalf("repeat %d: Handle = %v, want logFilterDrop", i, act)
		}
	}
	f.Flush(ctx, now.Add(2*time.Second))
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlInfo || !strings.Contains(got.Msg, "suppressed 3") {
			t.Errorf("summary = level %v %q; want INFO with 'suppressed 3'", got.Level, got.Msg)
		}
	default:
		t.Fatal("expected an aggregation summary on Flush")
	}
}

func TestDeadLoopbackDNS_NonMatches(t *testing.T) {
	cases := []struct {
		name string
		src  events.Source
		msg  string
	}{
		{"proxy client port stays with the named-client filter", events.SrcSingBox,
			"ERROR[1331] connection: open outbound connection: dial tcp 127.0.0.1:3067: connectex: refused"},
		{"dns-exchange variant stays with dnsFailureLogFilter", events.SrcSingBox,
			"ERROR[0240] dns: exchange failed for x.com. IN A: dial tcp 127.0.0.1:53: connectex: actively refused"},
		{"non-singbox source", events.SrcSupervisor, b74LiveLine},
		{"timeout, not refused", events.SrcSingBox,
			"ERROR[1] connection: open outbound connection: dial tcp 127.0.0.1:53: i/o timeout"},
	}
	for _, c := range cases {
		if isSingBoxDeadLoopbackDNSDial(c.src, c.msg) {
			t.Errorf("%s: must not match: %q", c.name, c.msg)
		}
	}
}
