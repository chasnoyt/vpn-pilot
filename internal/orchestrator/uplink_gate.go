package orchestrator

import (
	"context"
	"fmt"
	"time"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/events"
)

// UplinkVerdict is the slice of internal/uplink.Monitor the orchestrator reads:
// the gate itself plus what the attention chip says about it.
type UplinkVerdict interface {
	activator.NetGate
	// Describe returns whether the host is offline (whatever the mode acts on),
	// since when, and a human description of what is missing.
	Describe() (offline bool, since time.Time, detail string)
}

// SetUplinkGate wires the uplink verdict. Call before Run; nil (the default)
// means "always online" and keeps every loop on its legacy cadence.
//
// While the gate reports offline the network probe loops (probes, egress
// visibility, direct egress, egress audit) skip their round — every probe
// would fail and raise findings about clients and DNS that are only symptoms
// of the missing uplink — and each loop re-probes the moment the uplink
// returns. The outbound-failure alarm (egress_alarm.go) does not raise while
// offline, and clears an active alert, for the same reason.
func (o *Orchestrator) SetUplinkGate(g UplinkVerdict) {
	o.uplinkGate = g
}

func (o *Orchestrator) uplinkOffline() bool {
	return o.uplinkGate != nil && o.uplinkGate.Offline()
}

func (o *Orchestrator) uplinkChanged() <-chan struct{} {
	if o.uplinkGate == nil {
		return nil
	}
	return o.uplinkGate.Changed()
}

// uplinkWatch lets one probe loop tell "the uplink just came back" apart from
// any other verdict change.
type uplinkWatch struct {
	o       *Orchestrator
	offline bool
}

func (o *Orchestrator) newUplinkWatch() *uplinkWatch {
	return &uplinkWatch{o: o}
}

// arm returns the channel to wait on and snapshots the state it guards. The
// channel is taken first, so a change racing the snapshot still wakes us.
func (w *uplinkWatch) arm() <-chan struct{} {
	ch := w.o.uplinkChanged()
	w.offline = w.o.uplinkOffline()
	return ch
}

// resumed reports whether the gate went from offline to online since arm.
func (w *uplinkWatch) resumed() bool {
	return w.offline && !w.o.uplinkOffline()
}

// startUplinkAlerts mirrors the uplink verdict into one attention chip. The
// uplink monitor already logs every transition, so this only feeds the TUI
// (guards-recovery.md: already-logging paths are not wrapped twice).
func (o *Orchestrator) startUplinkAlerts(ctx context.Context) {
	if o.uplinkGate == nil {
		return
	}
	go func() {
		raised := false
		for {
			ch := o.uplinkGate.Changed()
			offline, since, detail := o.uplinkGate.Describe()
			switch {
			case offline && !raised:
				raised = true
				o.sendUplinkAlert(uplinkOfflineFinding(since, detail, o.uplinkGate.Offline()))
			case !offline && raised:
				raised = false
				o.sendUplinkAlert(events.ConfigFinding{
					Level:   events.SevInfo,
					Field:   events.FieldUplinkOffline,
					Message: "internet uplink is back",
				})
			}
			select {
			case <-ctx.Done():
				return
			case <-ch:
			}
		}
	}()
}

func uplinkOfflineFinding(since time.Time, detail string, paused bool) events.ConfigFinding {
	msg := fmt.Sprintf("No internet uplink since %s — %s", since.Format("15:04:05"), detail)
	if paused {
		msg += "; CLI reconnects and network probes are paused"
	}
	return events.ConfigFinding{
		Level:      events.SevWarn,
		Field:      events.FieldUplinkOffline,
		Message:    msg,
		Suggestion: "Reconnect Wi-Fi/Ethernet — paused VPN reconnects and checks resume on their own",
	}
}

func (o *Orchestrator) sendUplinkAlert(f events.ConfigFinding) {
	select {
	case o.bus.Events <- events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: f}:
	default:
	}
}
