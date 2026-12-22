package activator

import (
	"sync/atomic"
	"time"
)

// NetGate tells activators whether the host has an internet uplink
// (internal/uplink.Monitor in production). While Offline reports true a
// run_by=cli client does not spawn connect attempts — without an uplink every
// one fails after its timeout, and each costs a shell, WMI queries and an AMSI
// scan (2026-10-02: 11 spawns in a 3.5-minute Wi-Fi drop). Failures that
// happen offline are not counted toward Frozen, and the first online
// transition starts an attempt at once instead of waiting out the backoff.
type NetGate interface {
	Offline() bool
	// Changed returns a channel closed at the next verdict change.
	Changed() <-chan struct{}
}

type netGateHolder struct{ g NetGate }

var netGate atomic.Pointer[netGateHolder]

// SetNetGate installs the process-wide gate; nil removes it (legacy
// behaviour: attempts never pause).
func SetNetGate(g NetGate) {
	if g == nil {
		netGate.Store(nil)
		return
	}
	netGate.Store(&netGateHolder{g: g})
}

func currentNetGate() NetGate {
	if h := netGate.Load(); h != nil {
		return h.g
	}
	return nil
}

// netGateOffline is false without a gate.
func netGateOffline() bool {
	g := currentNetGate()
	return g != nil && g.Offline()
}

// netGateChanged is nil without a gate; a nil channel never fires in select.
func netGateChanged() <-chan struct{} {
	if g := currentNetGate(); g != nil {
		return g.Changed()
	}
	return nil
}

// cliOfflineHeartbeat is the one attempt a paused client still gets: a wrong
// "offline" verdict degrades into a slow retry, never a dead stop.
var cliOfflineHeartbeat = 5 * time.Minute
