package winnet

import (
	"net/netip"
	"sort"
	"strings"
)

// NeighborState mirrors NL_NEIGHBOR_STATE (netioapi.h).
type NeighborState int

const (
	NeighborUnreachable NeighborState = 0
	NeighborIncomplete  NeighborState = 1
	NeighborProbe       NeighborState = 2
	NeighborDelay       NeighborState = 3
	NeighborStale       NeighborState = 4
	NeighborReachable   NeighborState = 5
	NeighborPermanent   NeighborState = 6
)

func (s NeighborState) String() string {
	switch s {
	case NeighborUnreachable:
		return "unreachable"
	case NeighborIncomplete:
		return "incomplete"
	case NeighborProbe:
		return "probe"
	case NeighborDelay:
		return "delay"
	case NeighborStale:
		return "stale"
	case NeighborReachable:
		return "reachable"
	case NeighborPermanent:
		return "permanent"
	}
	return "unknown"
}

// Neighbor is the outcome of one active neighbor (ARP) resolution.
type Neighbor struct {
	Addr  netip.Addr
	MAC   string // "00-11-22-33-44-55"; "" when unresolved
	State NeighborState
}

// Resolved reports whether the neighbor answered with a link-layer address.
func (n Neighbor) Resolved() bool {
	return n.MAC != "" && strings.Trim(n.MAC, "0-") != ""
}

// InterfaceGatewayV4 picks the IPv4 next hop the interface's own routes point
// at: the most common non-zero next hop among routes on ifIndex (ties: the
// lower address, for a stable answer). A VPN adapter typically carries a dozen
// split routes all through one virtual gateway (Cisco: 10.x.y.1); an
// interface whose routes are all on-link (WireGuard-style point-to-point)
// has none, and ok is false.
func InterfaceGatewayV4(routes []Route, ifIndex uint32) (netip.Addr, bool) {
	count := map[netip.Addr]int{}
	for _, r := range routes {
		if r.InterfaceIndex != ifIndex || r.Loopback {
			continue
		}
		hop := r.NextHop
		if !hop.IsValid() || !hop.Is4() || hop.IsUnspecified() {
			continue
		}
		count[hop]++
	}
	if len(count) == 0 {
		return netip.Addr{}, false
	}
	hops := make([]netip.Addr, 0, len(count))
	for h := range count {
		hops = append(hops, h)
	}
	sort.Slice(hops, func(i, j int) bool {
		if count[hops[i]] != count[hops[j]] {
			return count[hops[i]] > count[hops[j]]
		}
		return hops[i].Less(hops[j])
	})
	return hops[0], true
}
