package process

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

// Live lines from 2026-09-15, after the pilot reclaimed the underlay's
// historical loopback port and published it as a `mixed` inbound. Applications
// that had cached that address land in the pilot now, and Telegram opens and
// drops whole batches of probe connections while its real channel is already
// up: 254 ERROR lines in twenty minutes on a session where Telegram was
// working perfectly (five live flows, ~350 KB downloaded each).
//
// The churn is not new and not a fault -- it used to happen inside the
// underlay, where the pilot never saw it. What was new is that the B87 filter
// keyed on "inbound/http[" and so let the `mixed` inbound through.
const (
	mixedInboundAbortLine = "\x1b[31mERROR\x1b[0m[0121] inbound/mixed[legacy-proxy-in]: " +
		"process connection from 127.0.0.1:54567: write tcp 127.0.0.1:3067->127.0.0.1:54567: " +
		"wsasend: An established connection was aborted by the software in your host machine."

	mixedInboundLongLivedLine = "\x1b[31mERROR\x1b[0m[0130] [\x1b[38;5;51m4032002882\x1b[0m 16.16s] " +
		"inbound/mixed[legacy-proxy-in]: process connection from 127.0.0.1:54451: " +
		"write tcp 127.0.0.1:3067->127.0.0.1:54451: wsasend: An established connection was aborted by the software in your host machine."

	socksInboundCloseLine = "\x1b[31mERROR\x1b[0m[0044] inbound/socks[socks-in]: " +
		"process connection from 127.0.0.1:51020: use of closed network connection"
)

func TestClientChurn_MixedInboundIsFolded(t *testing.T) {
	for name, line := range map[string]string{
		"abort":      mixedInboundAbortLine,
		"long-lived": mixedInboundLongLivedLine,
		"socks":      socksInboundCloseLine,
	} {
		t.Run(name, func(t *testing.T) {
			bus := events.NewBus()
			ctx := testLogFilterCtx(bus)
			f := newConnectionForciblyClosedLogFilter()

			if act := f.Handle(ctx, line, time.Now()); act != logFilterDrop {
				t.Fatalf("Handle = %v, want logFilterDrop: local client churn must not reach the log as ERROR", act)
			}
		})
	}
}

func TestClientChurn_MixedInboundAggregatesIntoOneSummary(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	f := newConnectionForciblyClosedLogFilter()
	now := time.Now()

	for i := 0; i < 254; i++ {
		f.Handle(ctx, mixedInboundAbortLine, now)
	}
	f.Flush(ctx, now)

	select {
	case got := <-bus.Logs:
		if got.Level != events.LvlInfo {
			t.Errorf("summary level = %v, want INFO", got.Level)
		}
		if !strings.Contains(got.Msg, "254") {
			t.Errorf("summary must carry the count, got %q", got.Msg)
		}
	default:
		t.Fatal("expected one aggregated INFO summary on bus.Logs")
	}

	select {
	case extra := <-bus.Logs:
		t.Fatalf("expected exactly one summary, got a second: %q", extra.Msg)
	default:
	}
}

// The gate must stay narrow: a non-loopback peer on the same inbound is a
// configuration surprise (an inbound meant for local clients being reached
// from the network) and has to stay visible.
func TestClientChurn_NonLoopbackPeerStaysVisible(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	f := newConnectionForciblyClosedLogFilter()

	line := "\x1b[31mERROR\x1b[0m[0121] inbound/mixed[legacy-proxy-in]: " +
		"process connection from 192.168.1.44:54567: write tcp 127.0.0.1:3067->192.168.1.44:54567: " +
		"wsasend: An established connection was aborted by the software in your host machine."

	if act := f.Handle(ctx, line, time.Now()); act != logFilterContinue {
		t.Fatalf("Handle = %v, want logFilterContinue: a remote peer on a loopback-only inbound must stay visible", act)
	}
}

// An outbound failure carries different wording and must not be swallowed by
// the client-churn filter: "cannot reach the destination" and "the local app
// hung up" are different diagnoses.
func TestClientChurn_OutboundFailureNotSwallowed(t *testing.T) {
	bus := events.NewBus()
	ctx := testLogFilterCtx(bus)
	f := newConnectionForciblyClosedLogFilter()

	line := "\x1b[31mERROR\x1b[0m[0007] [1243178178 5.0s] outbound/urltest[ru-exit]: " +
		"dial tcp 198.51.100.88:443: i/o timeout"

	if act := f.Handle(ctx, line, time.Now()); act != logFilterContinue {
		t.Fatalf("Handle = %v, want logFilterContinue for an outbound dial failure", act)
	}
}
