package process

import (
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
)

// Live lines from 2026-10-03 (B150), ANSI included. The Windows system proxy
// pointed at the pilot's mixed inbound, Telegram held five live flows through
// it, and its HTTP-transport requests to the data centres still produced 117
// of these ERROR lines in 28 hours.
const (
	telegramProbeLineV4 = "\x1b[31mERROR\x1b[0m[64603] [\x1b[38;5;95m2002550095\x1b[0m 235ms] " +
		"inbound/mixed[legacy-proxy-in]: process connection from 127.0.0.1:61686: " +
		`Post "http://149.154.167.35/api": unexpected EOF`

	telegramProbeLineV6 = "\x1b[31mERROR\x1b[0m[70114] [\x1b[38;5;32m2840696295\x1b[0m 224ms] " +
		"inbound/mixed[legacy-proxy-in]: process connection from 127.0.0.1:55413: " +
		`Post "http://[2001:67c:4e8:f002::7]/api": unexpected EOF`
)

func TestTelegramHTTPProbe_FirstOccurrenceRewordedToInfo(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	f := newTelegramHTTPProbeLogFilter()

	if act := f.Handle(ctx, telegramProbeLineV4, time.Now()); act != logFilterDrop {
		t.Fatalf("Handle = %v, want logFilterDrop (raw ERROR replaced)", act)
	}
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlInfo {
			t.Errorf("reworded level = %v, want INFO", got.Level)
		}
		for _, want := range []string{"mixed[legacy-proxy-in]", "Telegram", "149.154.167.35", "B150"} {
			if !strings.Contains(got.Msg, want) {
				t.Errorf("reworded message missing %q: %q", want, got.Msg)
			}
		}
	default:
		t.Fatal("expected the reworded INFO on bus.Logs")
	}
}

// The count must survive the fold: repeats are silent until the interval
// elapses, then one summary carries how many there were and the last target.
func TestTelegramHTTPProbe_RepeatsRollUpWithCount(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	f := newTelegramHTTPProbeLogFilter()
	t0 := time.Now()

	f.Handle(ctx, telegramProbeLineV4, t0)
	<-bus.Logs // drain the first reword

	for i := 0; i < 4; i++ {
		if act := f.Handle(ctx, telegramProbeLineV4, t0.Add(time.Minute)); act != logFilterDrop {
			t.Fatalf("repeat %d: Handle = %v, want logFilterDrop", i, act)
		}
	}
	select {
	case early := <-bus.Logs:
		t.Fatalf("no summary expected inside the interval, got %q", early.Msg)
	default:
	}

	// The first line past the interval flushes the rollup, itself included.
	f.Handle(ctx, telegramProbeLineV6, t0.Add(telegramHTTPProbeAggregateInterval))
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlInfo {
			t.Errorf("summary level = %v, want INFO", got.Level)
		}
		for _, want := range []string{"suppressed 5", "2001:67c:4e8:f002::7", "mixed[legacy-proxy-in]"} {
			if !strings.Contains(got.Msg, want) {
				t.Errorf("summary missing %q: %q", want, got.Msg)
			}
		}
	default:
		t.Fatal("expected one rollup summary once the interval elapsed")
	}

	// Leftovers are reported when the pipe closes.
	f.Handle(ctx, telegramProbeLineV4, t0.Add(telegramHTTPProbeAggregateInterval+time.Second))
	f.Flush(ctx, t0.Add(telegramHTTPProbeAggregateInterval+2*time.Second))
	select {
	case got := <-bus.Logs:
		if !strings.Contains(got.Msg, "suppressed 1") {
			t.Errorf("final summary = %q, want 'suppressed 1'", got.Msg)
		}
	default:
		t.Fatal("expected the leftover count on Flush")
	}
}

func TestTelegramHTTPProbe_HostForms(t *testing.T) {
	const head = "ERROR[1] [1 200ms] inbound/mixed[legacy-proxy-in]: process connection from 127.0.0.1:50000: "
	cases := []struct {
		host   string
		wantDC string
	}{
		{"149.154.167.35", "149.154.167.35"},
		{"149.154.175.55:80", "149.154.175.55"},
		{"91.108.56.130", "91.108.56.130"},
		{"[2001:67c:4e8:f004::7]", "2001:67c:4e8:f004::7"},
		{"[2001:b28:f23d:f001::a]:80", "2001:b28:f23d:f001::a"},
	}
	for _, c := range cases {
		line := head + `Post "http://` + c.host + `/api": unexpected EOF`
		inbound, dc, ok := singBoxTelegramHTTPProbe(events.SrcSingBox, line)
		if !ok {
			t.Errorf("host %q: must match", c.host)
			continue
		}
		if inbound != "mixed[legacy-proxy-in]" || dc != c.wantDC {
			t.Errorf("host %q: got inbound=%q dc=%q, want mixed[legacy-proxy-in] / %q", c.host, inbound, dc, c.wantDC)
		}
	}

	httpInbound := "ERROR[1] inbound/http[http-bridge]: process connection from 127.0.0.1:50000: " +
		`Post "http://149.154.167.35/api": unexpected EOF`
	if inbound, _, ok := singBoxTelegramHTTPProbe(events.SrcSingBox, httpInbound); !ok || inbound != "http[http-bridge]" {
		t.Errorf("http inbound: got inbound=%q ok=%v, want http[http-bridge] / true", inbound, ok)
	}
}

// B150 is not "swallow any EOF": every near miss below is a different fact
// and has to keep its ERROR.
func TestTelegramHTTPProbe_NearMissesStayVisible(t *testing.T) {
	const head = "ERROR[1] [1 200ms] inbound/mixed[legacy-proxy-in]: process connection from 127.0.0.1:50000: "
	cases := []struct {
		name string
		src  events.Source
		msg  string
	}{
		{"address outside Telegram's ranges", events.SrcSingBox,
			head + `Post "http://203.0.113.7/api": unexpected EOF`},
		{"IPv6 outside Telegram's ranges", events.SrcSingBox,
			head + `Post "http://[2001:db8::7]/api": unexpected EOF`},
		{"hostname instead of an address", events.SrcSingBox,
			head + `Post "http://api.corp.example/api": unexpected EOF`},
		{"another path", events.SrcSingBox,
			head + `Post "http://149.154.167.35/api/v1/upload": unexpected EOF`},
		{"another method", events.SrcSingBox,
			head + `Get "http://149.154.167.35/api": unexpected EOF`},
		{"another failure", events.SrcSingBox,
			head + `Post "http://149.154.167.35/api": dial tcp 149.154.167.35:80: i/o timeout`},
		{"non-loopback peer", events.SrcSingBox,
			"ERROR[1] inbound/mixed[legacy-proxy-in]: process connection from 192.168.1.44:50000: " +
				`Post "http://149.154.167.35/api": unexpected EOF`},
		{"not an http/mixed inbound", events.SrcSingBox,
			"ERROR[1] inbound/tun[tun-in]: process connection from 127.0.0.1:50000: " +
				`Post "http://149.154.167.35/api": unexpected EOF`},
		{"non-singbox source", events.SrcSupervisor, telegramProbeLineV4},
		{"DNS failure that merely ends in the same words", events.SrcSingBox,
			"ERROR[1] dns: exchange failed for dns.msftncsi.com. IN A: unexpected EOF"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bus := events.NewBus()
			ctx := testLogFilterCtx(bus)
			ctx.source = c.src
			f := newTelegramHTTPProbeLogFilter()
			if act := f.Handle(ctx, c.msg, time.Now()); act != logFilterContinue {
				t.Fatalf("Handle = %v, want logFilterContinue: %q", act, c.msg)
			}
		})
	}
}

// Through the whole pipeline: the probe line never surfaces as ERROR, and a
// look-alike to a foreign address still does (no earlier or later filter may
// change either outcome).
func TestTelegramHTTPProbe_Pipeline(t *testing.T) {
	bus := events.NewBus()
	p := newLogFilterPipeline(RunnerSpec{Source: events.SrcSingBox}, bus, zerolog.Nop(), func() bool { return false }, nil)
	now := time.Now()

	p.Handle(telegramProbeLineV4, events.LvlError, now)
	p.Handle(telegramProbeLineV6, events.LvlError, now.Add(time.Second))
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlInfo || !strings.Contains(got.Msg, "B150") {
			t.Fatalf("first log = level %v %q; want the reworded INFO", got.Level, got.Msg)
		}
	default:
		t.Fatal("expected the reworded INFO from the pipeline")
	}
	select {
	case extra := <-bus.Logs:
		t.Fatalf("the repeat must stay silent, got level %v %q", extra.Level, extra.Msg)
	default:
	}

	foreign := "\x1b[31mERROR\x1b[0m[64604] inbound/mixed[legacy-proxy-in]: process connection from 127.0.0.1:61700: " +
		`Post "http://203.0.113.7/api": unexpected EOF`
	p.Handle(foreign, events.LvlError, now.Add(2*time.Second))
	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlError || !strings.Contains(got.Msg, "203.0.113.7") {
			t.Fatalf("foreign look-alike = level %v %q; want the raw ERROR", got.Level, got.Msg)
		}
	default:
		t.Fatal("a look-alike to a foreign address must reach the log as ERROR")
	}
}
