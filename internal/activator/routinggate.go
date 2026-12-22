package activator

import (
	"sync/atomic"
	"time"
)

// RoutingGate tells run_by=cli activators whether the routing owner
// (sing-box) is running (the orchestrator in production). A tunnel client
// whose underlay rides sing-box — an OpenVPN endpoint routed through a policy
// exit — must not dial before the TUN exists: its first handshake would leave
// over the raw uplink with the host's own address, and the flow breaks when
// sing-box takes the route seconds later. Clients start before sing-box
// (parallel-start), so without the gate the first attempt after every pilot
// start raced it (2026-09-30: CLI connect 10 s before "sing-box running").
type RoutingGate interface {
	RoutingReady() bool
}

type routingGateHolder struct{ g RoutingGate }

var routingGate atomic.Pointer[routingGateHolder]

// SetRoutingGate installs the process-wide gate; nil removes it (legacy
// behaviour: attempts never wait for the routing owner).
func SetRoutingGate(g RoutingGate) {
	if g == nil {
		routingGate.Store(nil)
		return
	}
	routingGate.Store(&routingGateHolder{g: g})
}

// routingReady is true without a gate.
func routingReady() bool {
	h := routingGate.Load()
	return h == nil || h.g.RoutingReady()
}

// cliRoutingWait bounds the wait: a sing-box that never comes up (ConfigError,
// port conflict) degrades into a late attempt, never a dead stop.
// cliRoutingPoll is the readiness poll — one atomic load and a state read.
var (
	cliRoutingWait = 60 * time.Second
	cliRoutingPoll = 250 * time.Millisecond
)
