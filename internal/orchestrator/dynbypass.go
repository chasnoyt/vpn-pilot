package orchestrator

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/dynbypass"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/sbgen"
)

// Dynamic destination-bypass maintainers — the supervisor half of the
// find_process removal (see sbgen's DNSResolverRuleSetTag comment for the
// full rationale). Two lists, two cadences, one loop:
//
//   - resolver list (pilot-dns-resolvers.rules.json): REPLACED from live
//     adapter DNS state every tick — a resolver that left the adapter must
//     leave the bypass, otherwise queries to it go direct into a dead server;
//   - client endpoints (pilot-client-endpoints.rules.json): UNIONED with
//     observations — a learned VPN-server address persists so the client's
//     recovery dials stay direct even while it is down and fail-closed is
//     armed.
//
// Guards-recovery discipline: this is not a recovery action but generator
// state maintenance — the same authority the old auto process_name rule had,
// with the same executable catalog; every learned entry is logged with the
// owning process so the bypass surface stays auditable; writes are
// tmp+rename and only-on-change so sing-box's fswatch sees one reload per
// real change.

var (
	// dynBypassResolverInterval paces adapter-DNS refresh. Resolver churn is
	// event-shaped (VPN connect/disconnect, DHCP renew); 15s keeps the window
	// where a freshly pushed corp resolver is still hijacked short without
	// polling the adapter stack aggressively.
	dynBypassResolverInterval = 15 * time.Second
	// dynBypassEndpointInterval paces the endpoint scan. 10s means a brand-new
	// VPN server address is learned within one reconnect attempt; the scan is
	// one Toolhelp32 snapshot + one TCP-table fetch — the same pair of
	// syscalls the removed in-path lookup burned on EVERY connection.
	dynBypassEndpointInterval = 10 * time.Second
	// dynBypassErrCooldown rate-limits failure logging; the lists keep their
	// last content on errors, which is safe (stale bypass, never a leak).
	dynBypassErrCooldown = 10 * time.Minute
)

type dynBypassState struct {
	procs      map[string]bool
	lastErrLog time.Time
}

func (s *dynBypassState) setProfile(cfg *config.Config, profile string) {
	s.procs = map[string]bool{}
	for _, name := range sbgen.AutoBypassProcessNames(cfg, profile) {
		s.procs[dynbypass.NormalizeProcessName(name)] = true
	}
}

// startDynamicBypassLoop launches the maintainer. Auto config mode only — in
// manual mode the user's sing-box config does not reference our rule-set
// files. The returned channel receives the active profile on switches (same
// contract as the other guard loops) — the endpoint scanner needs it to know
// which executables to attribute.
func (o *Orchestrator) startDynamicBypassLoop(ctx context.Context, profile string) profileUpdates {
	if o.cfg() == nil || o.cfg().SingBox.ConfigMode != config.SingBoxConfigModeAuto || o.cfg().SingBox.EffectivePath == "" {
		return nil
	}
	profiles := newProfileUpdates()
	o.goBackgroundWriter(func() {
		state := &dynBypassState{}
		state.setProfile(o.cfg(), profile)
		// First pass immediately: render materialises the files empty; fill
		// them before the first flows need the bypass.
		o.assertResolverBypass(state)
		o.assertEndpointBypass(state)
		resolverTicker := time.NewTicker(dynBypassResolverInterval)
		defer resolverTicker.Stop()
		endpointTicker := time.NewTicker(dynBypassEndpointInterval)
		defer endpointTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-profiles:
				state.setProfile(o.cfg(), p)
				o.assertEndpointBypass(state)
			case <-resolverTicker.C:
				o.assertResolverBypass(state)
			case <-endpointTicker.C:
				o.assertEndpointBypass(state)
			}
		}
	})
	return profiles
}

// collectResolversFn is the adapter DNS scan; tests replace it.
var collectResolversFn = dynbypass.CollectResolvers

// dynBypassTUNPrefix is the TUN's own subnet in masked form; addresses inside
// it never enter a bypass list (the peer-DNS hijack rule must keep winning).
func dynBypassTUNPrefix() netip.Prefix {
	p, err := netip.ParsePrefix(sbgen.TUNAddress())
	if err != nil {
		return netip.Prefix{}
	}
	return p.Masked()
}

// assertResolverBypass rebuilds the resolver list from live adapter state and
// rewrites the rule-set file when it changed.
func (o *Orchestrator) assertResolverBypass(state *dynBypassState) {
	addrs, err := collectResolversFn()
	if err != nil {
		o.logDynBypassErr(state, "adapter DNS scan", err)
		return
	}
	tun := dynBypassTUNPrefix()
	seen := map[string]bool{}
	cidrs := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if !dynbypass.EligibleResolver(a, tun) {
			continue
		}
		cidr := a.Unmap().String() + "/32"
		if seen[cidr] {
			continue
		}
		seen[cidr] = true
		cidrs = append(cidrs, cidr)
	}
	body := dynbypass.RenderBody(cidrs)
	path := sbgen.DNSResolverRuleSetPath(o.cfg())
	current, err := os.ReadFile(path)
	if err == nil && bytes.Equal(current, body) {
		return
	}
	if err := writeFailClosedRuleSet(path, body); err != nil {
		o.logDynBypassErr(state, "resolver rule-set write", err)
		return
	}
	if len(cidrs) == 0 {
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
			"dns-resolver bypass: no eligible adapter resolvers — port-53 bypass list emptied")
		return
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("dns-resolver bypass: %d adapter resolver(s) → direct at port 53 (%s)",
			len(cidrs), strings.Join(cidrs, ", ")))
}

// assertEndpointBypass folds this tick's attributed endpoint observations
// into the learned list. Additive: quiet clients keep their entries.
func (o *Orchestrator) assertEndpointBypass(state *dynBypassState) {
	if len(state.procs) == 0 {
		return
	}
	endpoints, err := dynbypass.CollectClientEndpoints(state.procs)
	if err != nil {
		o.logDynBypassErr(state, "client endpoint scan", err)
		return
	}
	tun := dynBypassTUNPrefix()
	observedProc := map[string]string{}
	observed := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		if !dynbypass.EligibleEndpoint(ep.Addr, tun) {
			continue
		}
		cidr := ep.Addr.Unmap().String() + "/32"
		if _, dup := observedProc[cidr]; dup {
			continue
		}
		observedProc[cidr] = ep.Proc
		observed = append(observed, cidr)
	}
	if len(observed) == 0 {
		return
	}
	path := sbgen.ClientEndpointRuleSetPath(o.cfg())
	current, _ := os.ReadFile(path)
	existing := dynbypass.ParseCIDRs(current)
	merged := dynbypass.MergeEndpoints(existing, observed)
	body := dynbypass.RenderBody(merged)
	if bytes.Equal(current, body) {
		return
	}
	if err := writeFailClosedRuleSet(path, body); err != nil {
		o.logDynBypassErr(state, "endpoint rule-set write", err)
		return
	}
	known := map[string]bool{}
	for _, c := range existing {
		known[c] = true
	}
	added := make([]string, 0, len(observed))
	for _, c := range observed {
		if !known[c] {
			added = append(added, c+" ("+observedProc[c]+")")
		}
	}
	if len(added) == 0 {
		return
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("client-endpoint bypass: learned %s — %d endpoint(s) total ride direct past the TUN",
			strings.Join(added, ", "), len(merged)))
}

func (o *Orchestrator) logDynBypassErr(state *dynBypassState, what string, err error) {
	if time.Since(state.lastErrLog) < dynBypassErrCooldown {
		return
	}
	state.lastErrLog = time.Now()
	logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
		fmt.Sprintf("dynamic bypass: %s failed: %v — bypass lists keep their last content", what, err))
}
