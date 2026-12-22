package orchestrator

import (
	"strings"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/probe"
	"singbox-watchdog/internal/process"
	"singbox-watchdog/internal/sbgen"
)

// egressOwner implements process.RunnerSpec.EgressOwner: the underlay client a
// failed destination goes through, and whether that client could carry it at
// this moment. Only an explicit rule attributes — a DNS rule for a name from a
// `dns: exchange failed` line, a route rule for a dialled host — because the
// default path is the profile's egress selector, which the static prediction
// does not see. Ready needs both the activator's Up and a fail-closed verdict
// that no longer holds the client's routes: the guard re-opens them on its
// next tick (≤5 s), and flows in that gap still fail with EPERM.
func (o *Orchestrator) egressOwner(host string, dnsName bool) process.EgressOwner {
	cfg := o.cfg()
	if cfg == nil {
		return process.EgressOwner{}
	}
	profile, _ := o.activeProfile.Load().(string)
	pred := probe.PredictPath(cfg, profile, host)
	client := ""
	switch {
	case dnsName && pred.DNSRuleIdx >= 0:
		client = strings.TrimPrefix(pred.DNSDetour, "via:")
		if client == pred.DNSDetour {
			client = "" // direct / block / tag:<extra-outbound>
		}
	case !dnsName && pred.RouteRuleIdx >= 0:
		client = pred.Client
	}
	if client == "" {
		return process.EgressOwner{}
	}
	state, watched := o.underlayState(client)
	if !watched {
		// Not a client of the running profile: no evidence it is down.
		return process.EgressOwner{}
	}
	return process.EgressOwner{
		Client: client,
		Scoped: client != sbgen.DefaultEgressClient(cfg, profile),
		Ready:  state == activator.StateUp && !o.routeHeldDown(client),
	}
}

// underlayState samples one watched client's activator state.
func (o *Orchestrator) underlayState(name string) (activator.State, bool) {
	o.underlayMu.Lock()
	refs := o.underlay
	o.underlayMu.Unlock()
	for _, c := range refs {
		if c.name == name && c.a != nil {
			return c.a.Observe(), true
		}
	}
	return activator.StateDown, false
}

// noteRouteVerdict records the fail-closed guard's verdict for one client
// (true = its routes point at block or the fallback exit).
func (o *Orchestrator) noteRouteVerdict(name string, down bool) {
	o.routeDownMu.Lock()
	defer o.routeDownMu.Unlock()
	if o.routeDown == nil {
		o.routeDown = map[string]bool{}
	}
	o.routeDown[name] = down
}

func (o *Orchestrator) routeHeldDown(name string) bool {
	o.routeDownMu.Lock()
	defer o.routeDownMu.Unlock()
	return o.routeDown[name]
}
