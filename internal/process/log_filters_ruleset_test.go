package process

import (
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/events"
)

// The line sing-box 1.11.15 prints for a rule-set file in use, colour codes
// included, must yield the tag; a parse error and other sources must not.
func TestRuleSetReloadFailureFilter(t *testing.T) {
	const busy = "\x1b[31mERROR\x1b[0m[281480] router: reload rule-set pilot-dnsfb-corp-vpn: open C:\\pilot\\bin\\sing-box\\pilot-dnsfb-corp-vpn.rules.json: The process cannot access the file because it is being used by another process."
	var got []string
	pipeline := func(src events.Source) (*logFilterPipeline, *events.Bus) {
		bus := events.NewBus()
		return newLogFilterPipeline(RunnerSpec{Source: src, OnRuleSetReloadFailure: func(tag string) { got = append(got, tag) }},
			bus, zerolog.Nop(), func() bool { return false }, nil), bus
	}
	p, bus := pipeline(events.SrcSingBox)
	p.Handle(busy, events.LvlWarn, time.Now())
	if len(got) != 1 || got[0] != "pilot-dnsfb-corp-vpn" {
		t.Fatalf("reported %q, want the tag once", got)
	}
	select {
	case e := <-bus.Logs:
		if !strings.Contains(e.Msg, "being used by another process") {
			t.Fatalf("forwarded %q", e.Msg)
		}
	default:
		t.Fatal("the original line must stay in the log")
	}
	p.Handle("ERROR[1] router: reload rule-set pilot-x: parse rule-set[0]: invalid character", events.LvlWarn, time.Now())
	other, _ := pipeline(events.SrcSupervisor)
	other.Handle(busy, events.LvlWarn, time.Now())
	if len(got) != 1 {
		t.Fatalf("reported %q, want nothing new", got)
	}
}
