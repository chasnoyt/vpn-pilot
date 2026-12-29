package ui

import (
	"fmt"
	"sort"
	"strings"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

const (
	attentionScoreStartupError = 10000
	attentionScoreConfigError  = 9500
	attentionScoreOwnerDown    = 9000
	attentionScoreClientFrozen = 8000
	attentionScoreRuntimeAlert = 7000
	attentionScorePreRouting   = 7600
	attentionScoreClientDown   = 4000
	attentionScoreNextStep     = 1000

	attentionAliasMax       = 120
	attentionAliasTargetMax = 42

	attentionAliasStartupAdmin       = "startup:admin"
	attentionAliasStartupError       = "startup:error"
	attentionAliasStartupWarn        = "startup:warn"
	attentionAliasConfigBinary       = "sing-box:config:binary"
	attentionAliasConfigYAML         = "sing-box:config:yaml"
	attentionAliasConfigBindConflict = "sing-box:config:bind-conflict"
	attentionAliasConfigPermission   = "sing-box:config:permission"
	attentionAliasConfigMissingDep   = "sing-box:config:missing-dep"
	attentionAliasOwnerFrozen        = "sing-box:owner:frozen"
	attentionAliasOwnerExited        = "sing-box:owner:exited"
	attentionAliasOwnerStop          = "sing-box:owner:shutdown"
	attentionAliasOwnerGeneric       = "sing-box:owner:generic"

	attentionAliasRuntimeDNS              = "runtime:dns"
	attentionAliasRuntimeDNSOwner         = "runtime:dns-owner"
	attentionAliasRuntimeDNSOwnerGeneric  = "runtime:dns-owner-generic"
	attentionAliasRuntimeDNSPacket        = "runtime:dns-packet"
	attentionAliasRuntimeProxyDown        = "runtime:proxy-down"
	attentionAliasRuntimeProxyTransport   = "runtime:proxy-transport"
	attentionAliasRuntimeOwnership        = "runtime:ownership"
	attentionAliasRuntimeOwnershipStopped = "runtime:ownership-stopped"
	attentionAliasRuntimeAccessGroups     = "runtime:access-groups"
	attentionAliasRuntimeEgress           = "runtime:egress"
	attentionAliasRuntimeTUN              = "runtime:tun"
	attentionAliasRuntimeTunnelV6         = "runtime:tunnel-v6-bypass"
	attentionAliasRuntimeTunnelRoutes     = "runtime:tunnel-routes"
	attentionAliasRuntimeTarget           = "runtime:target"
	attentionAliasRuntimeGeneric          = "runtime:generic"
	attentionAliasRuntimeUnderlayLeak     = "runtime:underlay-leak"
	attentionAliasRuntimeUnderlayRejects  = "runtime:underlay-rejects"
	attentionAliasRuntimeUnderlayDegraded = "runtime:underlay-degraded"
	attentionAliasRuntimeUnderlayFlap     = "runtime:underlay-flap"
	attentionAliasRuntimeProxyStalled     = "runtime:proxy-stalled"
	attentionAliasRuntimeEgressBridge     = "runtime:egress-bridge-fail-closed"
	attentionAliasRuntimeEgressBridgeDown = "runtime:egress-bridge-blackout"
	attentionAliasRuntimeEgressBridgeGone = "runtime:egress-bridge-listener"
	attentionAliasRuntimeTUNTCPPlane      = "runtime:tun-tcp-plane"
	attentionAliasRuntimeUplinkOffline    = "runtime:uplink-offline"
	attentionAliasRuntimeEgressFailing    = "runtime:egress-failing"
	attentionAliasRuntimeIPv6Leak         = "runtime:ipv6-leak"
	attentionAliasRuntimeGeoMismatch      = "runtime:geo-mismatch"
	attentionAliasRuntimeTunnelDataDead   = "runtime:tunnel-data-dead"
	attentionAliasRuntimeTunnelDataStuck  = "runtime:tunnel-data-stuck"
	attentionAliasRuntimeTunnelDataCheck  = "runtime:tunnel-data-check"
	attentionAliasRuntimeHelperAbandoned  = "runtime:helper-abandoned"
	attentionAliasPreRoutingOpenVPN       = "pre-routing:openvpn-bootstrap"

	attentionAliasClientDefaultFrozen = "client:default:frozen"
	attentionAliasClientDefaultDown   = "client:default:down"
	attentionAliasClientRouteFrozen   = "client:route:frozen"
	attentionAliasClientRouteDown     = "client:route:down"
	attentionAliasClientUserFrozen    = "client:user:frozen"
	attentionAliasClientUserDown      = "client:user:down"
	attentionAliasClientManagedFrozen = "client:managed:frozen"
	attentionAliasClientManagedDown   = "client:managed:down"
	attentionAliasClientNeedsUser     = "client:needs-user"

	attentionAliasNextConfigure = "next:configure"
	attentionAliasNextVerify    = "next:verify"
)

var attentionAliasText = map[string]string{
	attentionAliasStartupAdmin:       "startup: run as Administrator",
	attentionAliasStartupError:       "startup: fix startup blocker",
	attentionAliasStartupWarn:        "startup: review startup warning",
	attentionAliasConfigBinary:       "sing-box: install sing-box.exe or fix singbox.path",
	attentionAliasConfigYAML:         "sing-box: fix config.yaml in Advanced Wizard [w]",
	attentionAliasConfigBindConflict: "sing-box: stop the holder process and restart [o]",
	attentionAliasConfigPermission:   "sing-box: restart watchdog as Administrator (UAC)",
	attentionAliasConfigMissingDep:   "sing-box: fix the missing dependency and restart [o]",
	attentionAliasOwnerFrozen:        "sing-box: routing owner frozen; check logs",
	attentionAliasOwnerExited:        "sing-box: routing owner stopped; restart [o]",
	attentionAliasOwnerStop:          "sing-box: shutdown in progress",
	attentionAliasOwnerGeneric:       "sing-box: routing owner needs action",

	attentionAliasRuntimeDNS:              "sing-box: DNS path fails after Pilot",
	attentionAliasRuntimeDNSOwner:         "%s: turn off TUN/DNS; keep proxy ON",
	attentionAliasRuntimeDNSOwnerGeneric:  "DNS: non-Pilot DNS active",
	attentionAliasRuntimeDNSPacket:        "sing-box: malformed DNS packets on TUN path",
	attentionAliasRuntimeProxyDown:        "%s: proxy port unavailable",
	attentionAliasRuntimeProxyTransport:   "%s: proxy transport unstable",
	attentionAliasRuntimeOwnership:        "sing-box: OS route/DNS ownership conflict",
	attentionAliasRuntimeOwnershipStopped: "sing-box: OS route/DNS conflict observed",
	attentionAliasRuntimeAccessGroups:     "routing policy proposal ready in Routing Master [r]",
	attentionAliasRuntimeEgress:           "%s: review unknown outbound endpoints",
	attentionAliasRuntimeTUN:              "%s: turn off TUN; keep proxy ON",
	attentionAliasRuntimeTunnelV6:         "%s: disable IPv6 on its adapter (or accept the bypass)",
	attentionAliasRuntimeTunnelRoutes:     "%s: restart routing owner [o] to re-install routes",
	attentionAliasRuntimeTarget:           "%s: runtime action needed",
	attentionAliasRuntimeGeneric:          "runtime action needed",
	attentionAliasRuntimeUnderlayLeak:     "%s: restart it — its core is leaking threads/handles",
	attentionAliasRuntimeUnderlayRejects:  "%s: restart it — it is rejecting upstream connections",
	attentionAliasRuntimeUnderlayDegraded: "%s: restart it now — leaking and refusing traffic",
	attentionAliasRuntimeUnderlayFlap:     "%s: restart it — its listener keeps dropping out",
	attentionAliasRuntimeProxyStalled:     "%s: check its node/upstream — core stopped accepting",
	// No %s: the subject is the bridge itself, not a configured client.
	attentionAliasRuntimeEgressBridge:     "egress bridge: check sing-box — it is refusing requests",
	attentionAliasRuntimeEgressBridgeDown: "egress bridge: restart sing-box — it refuses every request",
	attentionAliasRuntimeEgressBridgeGone: "egress bridge: free its listen port — supervisor is retrying",
	attentionAliasRuntimeTUNTCPPlane:      "sing-box: point apps at the egress bridge — TUN TCP plane is dead",
	attentionAliasRuntimeUplinkOffline:    "network: reconnect Wi-Fi/Ethernet — VPN reconnects resume on their own",
	// No %s: the finding is about the egress path, not one configured client;
	// when one client is to blame the pane line (Suggestion) names it.
	attentionAliasRuntimeEgressFailing: "egress: outbound connections failing — trace a host [t]",
	attentionAliasRuntimeIPv6Leak:      "egress: disable IPv6 on the host adapters",
	attentionAliasRuntimeGeoMismatch:   "egress: check this profile's exit client, then run checks [d]",
	// tunnel-health data plane: the adapter is Up, traffic does not cross it.
	// [n] drops and rebuilds the session (it no longer re-runs connect only).
	attentionAliasRuntimeTunnelDataDead:  "%s: tunnel carries no traffic — reconnect it [n]",
	attentionAliasRuntimeTunnelDataStuck: "%s: still no traffic after auto reconnects — reconnect it [n]",
	attentionAliasRuntimeTunnelDataCheck: "%s: tunnel DNS silent — reconnect [n] if its sites fail",
	// A killed helper the host would not let exit (internal/boundedexec).
	attentionAliasRuntimeHelperAbandoned: "host: reboot Windows — a killed helper process will not exit",
	attentionAliasPreRoutingOpenVPN:      "OpenVPN: add direct bootstrap before Routing Master",

	attentionAliasClientDefaultFrozen: "%s: default route client frozen",
	attentionAliasClientDefaultDown:   "%s: default route client unavailable",
	attentionAliasClientRouteFrozen:   "%s: routed client frozen",
	attentionAliasClientRouteDown:     "%s: routed client unavailable",
	attentionAliasClientUserFrozen:    "%s: frozen; reopen or restart client",
	attentionAliasClientUserDown:      "%s: start/connect in native GUI",
	attentionAliasClientManagedFrozen: "%s: frozen after retries; check logs",
	attentionAliasClientManagedDown:   "%s: unavailable; supervisor is retrying",
	// The CTA is the activator's own Suggestion (failure policy hold, B177).
	attentionAliasClientNeedsUser: "%s: %s",

	attentionAliasNextConfigure: "profile ready: configure routing policy [r]/[m]",
	attentionAliasNextVerify:    "profile ready: verify route with Trace URL [t]",
}

type attentionItem struct {
	id           string
	target       string
	alias        string
	text         string
	info         string
	level        events.Severity
	score        int
	state        events.Kind
	source       string
	profileOrder int
	// navTab is the dashboard tab Enter drills into from the Actions-needed
	// list (the "where does this lead?" edge of the symptom->object->action
	// graph). Zero value is tabDashboard (Dashboard), a safe "stay here" default.
	navTab dashboardTab
	// navClient, when set, names the client to preselect on navTab (focus its
	// stack card). Empty means "no specific object to preselect".
	navClient string
}

// clientTargetName returns target if it names a real client object worth
// preselecting on navigation, or "" for the routing owner / unattributed
// alerts (target=="sing-box" or empty) where there is no single client card.
func clientTargetName(target string) string {
	t := strings.TrimSpace(target)
	if t == "" || t == "sing-box" {
		return ""
	}
	return t
}

// runtimeAttentionNav maps a runtime alert to its drill destination. It reuses
// the same category predicates as runtimeAttentionAlias so the navigation edge
// and the CTA text agree: a route/DNS ownership conflict points at Control,
// a proxy/client surface issue at the Dashboard client card, an access-group
// proposal at Edit routes, an egress review at Connections.
func runtimeAttentionNav(alert events.ConfigFinding, target string) (dashboardTab, string) {
	switch {
	case runtimeAlertIsRouteOwnership(alert), runtimeAlertIsDNSOwner(alert):
		return tabControl, ""
	// The System proxy tab is where the WinINET/WinHTTP/env layers are shown
	// and can be changed by hand -- exactly what this finding is about.
	case runtimeAlertIsSystemProxyLeak(alert):
		return tabSysProxy, ""
	// A process leaking into an underlay port belongs on that client's card:
	// the port, its owner and the underlay's state are all there.
	case runtimeAlertIsLoopbackLeak(alert):
		return tabDashboard, clientTargetName(target)
	case runtimeAlertIsProxyIssue(alert), runtimeAlertIsUnderlayIssue(alert):
		return tabDashboard, clientTargetName(target)
	// The data-plane verdict lives on the client's card; [n] from the chip
	// must target that client (restartTarget follows navClient).
	case tunnelHealthAlert(alert):
		return tabDashboard, clientTargetName(target)
	// The per-host detail (host, via, cause, hits) is the Connections panel.
	case runtimeAlertIsEgressFailing(alert):
		return tabConnections, ""
	// Host-level: no client card or panel owns it; the log tail has the detail.
	case runtimeAlertIsHelperAbandoned(alert):
		return tabDashboard, ""
	}
	haystack := strings.ToLower(alert.Field + " " + alert.Message + " " + alert.Suggestion)
	switch {
	case strings.Contains(haystack, "access_groups") || strings.Contains(haystack, "access groups"):
		return tabConflicts, ""
	case strings.Contains(haystack, "egress") || strings.Contains(haystack, "outbound endpoint"):
		return tabConnections, ""
	case strings.Contains(haystack, "ownership") || strings.Contains(haystack, "route/dns owner") || strings.Contains(haystack, "tun"):
		return tabControl, ""
	case strings.Contains(haystack, "dns"):
		return tabRouting, ""
	}
	if t := clientTargetName(target); t != "" {
		return tabDashboard, t
	}
	return tabRouting, ""
}

func (m model) attentionQueue() []attentionItem {
	m.ensureRuntimeState()
	if m.derived.attentionOK {
		return append([]attentionItem(nil), m.derived.attention...)
	}
	items := make([]attentionItem, 0, len(m.startupAlerts)+len(m.clients)+1)
	items = append(items, m.startupAttentionItems()...)
	items = append(items, m.ownerAttentionItems()...)
	items = append(items, m.preRoutingAttentionItems()...)
	items = append(items, m.runtimeAttentionItems()...)
	items = append(items, m.clientAttentionItems()...)
	if !hasBlockingAttention(items) {
		if item, ok := m.profileNextStepAttentionItem(); ok {
			items = append(items, item)
		}
	}
	sortAttentionItems(items)
	for i := range items {
		items[i].alias = normalizeAttentionAlias(items[i].alias)
	}
	m.derived.attention = append([]attentionItem(nil), items...)
	m.derived.attentionOK = true
	return items
}

func (m model) preRoutingAttentionItems() []attentionItem {
	items := make([]attentionItem, 0, len(m.configFindings))
	for i, f := range m.configFindings {
		if f.Level < cfgLevelWarn || !isPreRoutingFinding(f) {
			continue
		}
		target := strings.TrimSpace(f.Client)
		if target == "" {
			target = "OpenVPN"
		}
		text := strings.TrimSpace(f.Suggestion)
		if text == "" {
			text = strings.TrimSpace(f.Message)
		}
		items = append(items, attentionItem{
			id:           fmt.Sprintf("pre-routing:%s:%d", f.Field, i),
			target:       target,
			alias:        attentionAlias(attentionAliasPreRoutingOpenVPN),
			text:         text,
			level:        f.Level,
			score:        attentionScorePreRouting,
			source:       "doctor",
			profileOrder: -1,
			navTab:       tabConflicts,
		})
	}
	return items
}

func hasBlockingAttention(items []attentionItem) bool {
	for _, item := range items {
		if item.level >= cfgLevelWarn {
			return true
		}
	}
	return false
}

func (m model) startupAttentionItems() []attentionItem {
	items := make([]attentionItem, 0, len(m.startupAlerts))
	for i, alert := range m.startupAlerts {
		title := strings.TrimSpace(alert.Title)
		if title == "" {
			title = "Startup attention"
		}
		level := cfgLevelWarn
		score := attentionScoreStartupError - 100
		if alert.Error {
			level = cfgLevelError
			score = attentionScoreStartupError
		}
		items = append(items, attentionItem{
			id:           fmt.Sprintf("startup:%d", i),
			target:       "startup",
			alias:        startupAttentionAlias(alert),
			text:         title,
			level:        level,
			score:        score,
			source:       "startup",
			profileOrder: -3,
		})
	}
	return items
}

func (m model) ownerAttentionItems() []attentionItem {
	switch m.state {
	case events.ConfigError:
		return []attentionItem{{
			id:           "sing-box:config-error",
			target:       "sing-box",
			alias:        configErrorAttentionAlias(m.configErrMsg, m.configErrCategory, m.configErrDetail),
			text:         configErrorAttentionText(m.configErrMsg, m.configErrCategory, m.configErrDetail),
			level:        cfgLevelError,
			score:        attentionScoreConfigError,
			state:        m.state,
			source:       "runtime",
			profileOrder: -2,
			navTab:       tabControl,
		}}
	case events.Frozen, events.Exited, events.Shutdown:
		return []attentionItem{{
			id:           "sing-box:" + m.state.String(),
			target:       "sing-box",
			alias:        ownerDownAttentionAlias(m.state),
			text:         ownerDownAttentionText(m.state),
			level:        cfgLevelError,
			score:        attentionScoreOwnerDown,
			state:        m.state,
			source:       "runtime",
			profileOrder: -2,
			navTab:       tabControl,
		}}
	}
	return nil
}

func (m model) runtimeAttentionItems() []attentionItem {
	items := make([]attentionItem, 0, len(m.runtimeAlerts))
	for i, alert := range m.runtimeAlerts {
		if alert.Level < cfgLevelWarn {
			continue
		}
		// Shown on the client's own row (clientAttentionItems), which keeps the
		// frozen client's rank; a second item would repeat it.
		if runtimeAlertIsClientNeedsUser(alert) && m.hasClientRow(alert.Client) {
			continue
		}
		target := strings.TrimSpace(alert.Client)
		if target == "" {
			target = "sing-box"
		}
		text := strings.TrimSpace(alert.Suggestion)
		if text == "" {
			text = strings.TrimSpace(alert.Message)
		}
		level := alert.Level
		score := attentionScoreRuntimeAlert
		if level >= cfgLevelError {
			score += 500
		}
		if runtimeAlertIsProxyIssue(alert) {
			score += 800
		}
		// A leaking/refusing underlay is the egress path itself failing, so it
		// outranks generic runtime notes; it stays below a route-ownership
		// conflict, which breaks routing for everything at once.
		if runtimeAlertIsUnderlayIssue(alert) || runtimeAlertIsEgressFailing(alert) {
			score += 800
		}
		// A tunnel that carries nothing while it shows Up is the same class:
		// the path the user relies on is failing.
		if tunnelHealthAlert(alert) {
			score += 800
		}
		// Traffic already leaving outside the pilot ranks with a failing egress
		// path: both mean the policy the user believes is in force is not.
		if runtimeAlertIsLoopbackLeak(alert) {
			score += 800
		}
		// ...and the system-proxy variant a step above it, because it is the
		// upstream cause of the per-process ones.
		if runtimeAlertIsSystemProxyLeak(alert) {
			score += 300
		}
		if runtimeAlertIsRouteOwnership(alert) {
			score += 1200
		}
		navTab, navClient := runtimeAttentionNav(alert, target)
		items = append(items, attentionItem{
			id:           fmt.Sprintf("runtime:%s:%s:%d", target, alert.Field, i),
			target:       target,
			alias:        runtimeAttentionAlias(alert, target, m.clientIsTunnel(target)),
			text:         text,
			info:         strings.TrimSpace(alert.Message),
			level:        level,
			score:        score,
			source:       "runtime",
			profileOrder: -1,
			navTab:       navTab,
			navClient:    navClient,
		})
	}
	return items
}

func (m model) clientAttentionItems() []attentionItem {
	items := make([]attentionItem, 0, len(m.clients))
	defaultClient := m.defaultRouteClient()
	refs := m.referencedRouteClients()
	for i, c := range m.clients {
		st := m.clientState[c.Name].kind
		if stateIsHealthy(st) {
			continue
		}
		text := clientNextAction(c, st)
		alias := clientAttentionAlias(c, st, defaultClient, refs)
		// A hold of the failure policy (the client tool reported a rejected
		// login or a broken setup) names its own action; the generic "frozen"
		// alias would send the user to the logs for a fact the pilot knows.
		if hold, ok := m.clientNeedsUserAlert(c.Name); ok && st == events.Frozen {
			alias = attentionAlias(attentionAliasClientNeedsUser, attentionAliasTarget(c.Name), strings.TrimSpace(hold.Suggestion))
			text = strings.TrimSpace(hold.Message)
		}
		level := cfgLevelWarn
		score := attentionScoreClientDown
		if st == events.Frozen {
			level = cfgLevelError
			score = attentionScoreClientFrozen
		}
		if c.Name == defaultClient {
			score += 1200
		} else if refs[c.Name] {
			score += 700
		}
		if isUserRunBy(c.RunBy) {
			score += 300
		} else if st != events.Frozen {
			score -= 500
		}
		items = append(items, attentionItem{
			id:           "client:" + c.Name,
			target:       c.Name,
			alias:        alias,
			text:         text,
			level:        level,
			score:        score,
			state:        st,
			source:       "runtime",
			profileOrder: i,
			navTab:       tabDashboard,
			navClient:    c.Name,
		})
	}
	return items
}

func (m model) profileNextStepAttentionItem() (attentionItem, bool) {
	if m.cfg == nil || m.firstStart != nil || m.isLoading() {
		return attentionItem{}, false
	}
	if strings.TrimSpace(m.activeProfile) == "" || len(m.clients) == 0 {
		return attentionItem{}, false
	}
	if m.state != events.Running {
		return attentionItem{}, false
	}
	for _, c := range m.clients {
		if m.clientState[c.Name].kind != events.Running {
			return attentionItem{}, false
		}
	}
	if m.routingRuntimeSummary().level >= cfgLevelWarn {
		return attentionItem{}, false
	}
	if hasConfiguredRoutingPolicy(m.cfg) {
		return attentionItem{
			id:           "next-step:verify",
			target:       "profile",
			alias:        attentionAlias(attentionAliasNextVerify),
			text:         "profile ready; trace a URL [t] or run doctor [d] to verify routing",
			level:        cfgLevelInfo,
			score:        attentionScoreNextStep,
			source:       "next-step",
			profileOrder: -1,
			navTab:       tabRouting,
		}, true
	}
	return attentionItem{
		id:           "next-step:configure",
		target:       "profile",
		alias:        attentionAlias(attentionAliasNextConfigure),
		text:         "profile ready; configure routing policy in Routing Master [r]/[m]",
		level:        cfgLevelInfo,
		score:        attentionScoreNextStep,
		source:       "next-step",
		profileOrder: -1,
		navTab:       tabConflicts,
	}, true
}

func hasConfiguredRoutingPolicy(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	if cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		return true
	}
	if strings.TrimSpace(cfg.Routing.Default) != "" || len(cfg.Routing.Rules) > 0 {
		return true
	}
	if len(cfg.AccessGroups) > 0 || len(cfg.DNS.Servers) > 0 || len(cfg.DNS.Rules) > 0 {
		return true
	}
	if len(cfg.SingBox.Overrides.ExtraRouteRules) > 0 || len(cfg.SingBox.Overrides.ExtraDNSRules) > 0 {
		return true
	}
	return false
}

func sortAttentionItems(items []attentionItem) {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].score != items[j].score {
			return items[i].score > items[j].score
		}
		if items[i].level != items[j].level {
			return items[i].level > items[j].level
		}
		if items[i].profileOrder != items[j].profileOrder {
			return items[i].profileOrder < items[j].profileOrder
		}
		if items[i].target != items[j].target {
			return strings.ToLower(items[i].target) < strings.ToLower(items[j].target)
		}
		return items[i].id < items[j].id
	})
}

func (m model) primaryAttention() (attentionItem, bool) {
	items := m.attentionQueue()
	if len(items) == 0 {
		return attentionItem{}, false
	}
	return items[0], true
}

func (m model) defaultRouteClient() string {
	return outboundClientName(m.defaultRoute())
}

func (m model) referencedRouteClients() map[string]bool {
	refs := map[string]bool{}
	if m.cfg == nil {
		return refs
	}
	if name := outboundClientName(m.cfg.Routing.Default); name != "" {
		refs[name] = true
	}
	for _, rule := range m.cfg.Routing.Rules {
		if name := outboundClientName(rule.Outbound); name != "" {
			refs[name] = true
		}
	}
	for _, server := range m.cfg.DNS.Servers {
		if name := outboundClientName(server.Detour); name != "" {
			refs[name] = true
		}
	}
	return refs
}

func outboundClientName(out string) string {
	out = strings.TrimSpace(out)
	if strings.HasPrefix(out, "via:") {
		return strings.TrimSpace(strings.TrimPrefix(out, "via:"))
	}
	return ""
}

func isUserRunBy(runBy string) bool {
	return runBy == "user" || runBy == "attach"
}

// configErrorAttentionText returns the **info** line shown in the routing-map
// "attention" pane. It describes *what happened* with structured facts from
// the classifier + portconflict lookup, no action verbs — the user reads
// this to understand the situation; the call-to-action half lives on the
// header alias (see configErrorAttentionAlias). Legacy non-categorized
// paths fall back to the FATAL tail so the user still sees raw context.
//
// See .claude/rules/ui-attention.md for the slot convention.
func configErrorAttentionText(msg, category string, detail map[string]string) string {
	switch category {
	case "bind-conflict":
		port := detail["port"]
		process := detail["process"]
		pid := detail["pid"]
		switch {
		case port != "" && process != "" && pid != "":
			return fmt.Sprintf("port %s held by %s (PID %s)", port, process, pid)
		case port != "" && process != "":
			return fmt.Sprintf("port %s held by %s", port, process)
		case port != "":
			return fmt.Sprintf("port %s already in use", port)
		default:
			return "a sing-box port is already in use"
		}
	case "permission-denied":
		return "permission denied at startup"
	case "missing-dep":
		if r := detail["resource"]; r != "" {
			return fmt.Sprintf("missing: %s", r)
		}
		return "a referenced file or adapter is missing"
	case "config-parse":
		return "config.yaml failed schema validation"
	}
	// Legacy path: surface the raw FATAL tail so the user still sees context.
	trimmed := strings.TrimSpace(msg)
	if trimmed == "" {
		return "sing-box reported a config error (no detail)"
	}
	return trimmed
}

func startupAttentionAlias(alert StartupAlert) string {
	haystack := strings.ToLower(alert.Title + " " + strings.Join(alert.Lines, " "))
	if strings.Contains(haystack, "admin") || strings.Contains(haystack, "elevat") || strings.Contains(haystack, "администратор") {
		return attentionAlias(attentionAliasStartupAdmin)
	}
	if alert.Error {
		return attentionAlias(attentionAliasStartupError)
	}
	return attentionAlias(attentionAliasStartupWarn)
}

// configErrorAttentionAlias returns the **call-to-action** line shown in
// the header chip (top-right). It is verb-led and carries the [hotkey] —
// the user glances here to know what to do next; the descriptive "what
// happened" half lives on the attention pane (see configErrorAttentionText).
//
// For BindConflict the CTA names the specific offending process whenever
// portconflict.Lookup resolved it ("kill node.exe (PID 71384) and restart
// [o]"), so the user can act without first reading the pane to find out
// who the "holder" is. For MissingDep the CTA names the missing resource
// for the same reason. Other categories use static map fallbacks.
//
// See .claude/rules/ui-attention.md for the slot convention.
func configErrorAttentionAlias(msg, category string, detail map[string]string) string {
	switch category {
	case "bind-conflict":
		process := detail["process"]
		pid := detail["pid"]
		port := detail["port"]
		switch {
		case process != "" && pid != "":
			return fmt.Sprintf("sing-box: kill %s (PID %s) and restart [o]", processWithExe(process), pid)
		case process != "":
			return fmt.Sprintf("sing-box: kill %s and restart [o]", processWithExe(process))
		case port != "":
			return fmt.Sprintf("sing-box: free port %s and restart [o]", port)
		default:
			return attentionAlias(attentionAliasConfigBindConflict)
		}
	case "permission-denied":
		return attentionAlias(attentionAliasConfigPermission)
	case "missing-dep":
		if r := detail["resource"]; r != "" {
			return fmt.Sprintf("sing-box: provide %s and restart [o]", r)
		}
		return attentionAlias(attentionAliasConfigMissingDep)
	case "config-parse":
		return attentionAlias(attentionAliasConfigYAML)
	}
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "binary") || strings.Contains(lower, "sing-box.exe") || strings.Contains(lower, "not found") {
		return attentionAlias(attentionAliasConfigBinary)
	}
	return attentionAlias(attentionAliasConfigYAML)
}

// processWithExe appends ".exe" to a process name if missing. winproc.Snapshot
// strips the suffix for canonical matching (so detail["process"] == "node"),
// but the user-visible CTA reads more naturally with the extension because
// Task Manager / Process Explorer / wmic all show it that way.
func processWithExe(name string) string {
	name = strings.TrimSpace(name)
	if name == "" {
		return ""
	}
	if strings.HasSuffix(strings.ToLower(name), ".exe") {
		return name
	}
	return name + ".exe"
}

func ownerDownAttentionAlias(state events.Kind) string {
	switch state {
	case events.Frozen:
		return attentionAlias(attentionAliasOwnerFrozen)
	case events.Exited:
		return attentionAlias(attentionAliasOwnerExited)
	case events.Shutdown:
		return attentionAlias(attentionAliasOwnerStop)
	default:
		return attentionAlias(attentionAliasOwnerGeneric)
	}
}

func ownerDownAttentionText(state events.Kind) string {
	switch state {
	case events.Frozen:
		return "sing-box cannot stably own routing; check logs and config"
	case events.Exited:
		return "sing-box is not owning routing; check logs and restart [o]"
	case events.Shutdown:
		return "shutdown is in progress"
	default:
		return "sing-box routing owner needs attention"
	}
}

func runtimeAttentionAlias(alert events.ConfigFinding, target string, tunnelClient bool) string {
	haystack := strings.ToLower(alert.Field + " " + alert.Message + " " + alert.Suggestion)
	// No uplink at all: every other chip is downstream of it. Field-first, the
	// copy names VPN reconnects and DNS, which the keyword branches would take
	// for a client or DNS problem.
	if runtimeAlertIsUplinkOffline(alert) {
		return attentionAlias(attentionAliasRuntimeUplinkOffline)
	}
	// Field-first: the subject is the host, not a client, and the copy names
	// pwsh/kernel/driver words no keyword branch below is meant for.
	if runtimeAlertIsHelperAbandoned(alert) {
		return attentionAlias(attentionAliasRuntimeHelperAbandoned)
	}
	// Field-first: the copy names DNS, proxy ports and tunnel adapters, which
	// the keyword branches below would each read as their own problem.
	if runtimeAlertIsEgressFailing(alert) {
		return attentionAlias(attentionAliasRuntimeEgressFailing)
	}
	// Field-first: "egress" in the Field would match the audit's branch below.
	switch strings.ToLower(strings.TrimSpace(alert.Field)) {
	case "egress.ipv6_leak":
		return attentionAlias(attentionAliasRuntimeIPv6Leak)
	case "egress.geo_mismatch":
		return attentionAlias(attentionAliasRuntimeGeoMismatch)
	}
	// tunnel-health: its copy says "tunnel", "DNS" and "Up" — the keyword
	// branches sent this to "DNS path fails after Pilot". The action is the
	// client's reconnect.
	if tunnelHealthAlert(alert) {
		lower := strings.ToLower(alert.Message)
		switch {
		case alert.Level >= events.SevError:
			return attentionAlias(attentionAliasRuntimeTunnelDataStuck, attentionAliasTarget(target))
		case strings.Contains(lower, "nothing crosses"):
			return attentionAlias(attentionAliasRuntimeTunnelDataDead, attentionAliasTarget(target))
		}
		return attentionAlias(attentionAliasRuntimeTunnelDataCheck, attentionAliasTarget(target))
	}
	// Underlay findings are matched on their Field FIRST, before any keyword
	// heuristic. Both of them carry the word "tunnel" in their copy ("check
	// karing tunnel/endpoint health"), which used to fall through to the
	// generic `contains "tun"` branch below and produce "turn off TUN; keep
	// proxy ON" — advice unrelated to a leaking or refusing core (the proxy
	// client's TUN is already off). The real action for both is: restart it.
	if underlayAlertIsDegraded(alert) {
		return attentionAlias(attentionAliasRuntimeUnderlayDegraded, attentionAliasTarget(target))
	}
	if underlayAlertIsResourceLeak(alert) {
		return attentionAlias(attentionAliasRuntimeUnderlayLeak, attentionAliasTarget(target))
	}
	if underlayAlertIsUpstreamRejects(alert) {
		return attentionAlias(attentionAliasRuntimeUnderlayRejects, attentionAliasTarget(target))
	}
	if underlayAlertIsListenerFlap(alert) {
		return attentionAlias(attentionAliasRuntimeUnderlayFlap, attentionAliasTarget(target))
	}
	// Same Field-first reason, one step more urgent: this finding's copy says
	// "egress bridge", and the generic `contains "egress"` branch further down
	// would read that as an outbound-endpoint problem and send the user to the
	// Egress panel. What actually failed is the supervisor's own consumer-facing
	// listener, and the action is upstream of it.
	if runtimeAlertIsEgressBridgeFailClosed(alert) {
		if alert.Level >= events.SevError {
			return attentionAlias(attentionAliasRuntimeEgressBridgeDown)
		}
		return attentionAlias(attentionAliasRuntimeEgressBridge)
	}
	// Field-first for the same reason as everything above: this finding's copy
	// is full of "TUN" and "port", and the keyword branches below would read it
	// as a proxy-client TUN to switch off. The plane that died belongs to
	// sing-box itself; the workable action is routing around it.
	if runtimeAlertIsTUNTCPPlane(alert) {
		return attentionAlias(attentionAliasRuntimeTUNTCPPlane)
	}
	// The bridge listener being down is not the fail-closed finding: fail-closed
	// means the listener is fine and upstream refuses; this means there is no
	// listener at all, and the fix is freeing the port, not poking sing-box.
	if runtimeAlertIsEgressBridgeListener(alert) {
		return attentionAlias(attentionAliasRuntimeEgressBridgeGone)
	}
	// A proxy port that still listens but stopped accepting is NOT the same
	// incident as a port nobody holds: "enable the proxy port" would send the
	// user to a switch that is already on.
	if runtimeAlertIsProxyStalled(alert) {
		return attentionAlias(attentionAliasRuntimeProxyStalled, attentionAliasTarget(target))
	}
	if runtimeAlertIsProxyDown(alert) {
		return attentionAlias(attentionAliasRuntimeProxyDown, attentionAliasTarget(target))
	}
	if runtimeAlertIsProxyTransport(alert) {
		return attentionAlias(attentionAliasRuntimeProxyTransport, attentionAliasTarget(target))
	}
	if runtimeAlertIsDNSOwner(alert) {
		if strings.TrimSpace(target) != "" && target != "sing-box" {
			return attentionAlias(attentionAliasRuntimeDNSOwner, attentionAliasTarget(target))
		}
		return attentionAlias(attentionAliasRuntimeDNSOwnerGeneric)
	}
	if runtimeAlertIsRouteOwnership(alert) {
		if strings.TrimSpace(target) != "" && target != "sing-box" {
			// "turn off TUN; keep proxy ON" is the CTA for proxy-self-tun
			// clients (Karing/v2rayN: их TUN лишний, SOCKS остаётся). For a
			// type=tunnel client (Cisco/OpenVPN) it is nonsense — there is no
			// proxy mode to keep. Give tunnel clients their real actions:
			// IPv6 capture -> close the v6 side channel; IPv4 capture ->
			// restart the owner so it re-installs its routes.
			if tunnelClient {
				if strings.Contains(haystack, "ipv6") {
					return attentionAlias(attentionAliasRuntimeTunnelV6, attentionAliasTarget(target))
				}
				return attentionAlias(attentionAliasRuntimeTunnelRoutes, attentionAliasTarget(target))
			}
			return attentionAlias(attentionAliasRuntimeTUN, attentionAliasTarget(target))
		}
		return attentionAlias(attentionAliasRuntimeOwnership)
	}
	if strings.Contains(haystack, "access_groups") || strings.Contains(haystack, "access groups") {
		return attentionAlias(attentionAliasRuntimeAccessGroups)
	}
	if strings.Contains(haystack, "egress") || strings.Contains(haystack, "outbound endpoint") {
		return attentionAlias(attentionAliasRuntimeEgress, attentionAliasTarget(target))
	}
	if strings.Contains(haystack, "ownership") || strings.Contains(haystack, "route/dns owner") {
		if strings.Contains(haystack, "no automatic restart performed") {
			return attentionAlias(attentionAliasRuntimeOwnershipStopped)
		}
		return attentionAlias(attentionAliasRuntimeOwnership)
	}
	if strings.Contains(haystack, "dns_packet") || strings.Contains(haystack, "malformed dns") || strings.Contains(haystack, "unpack request") {
		return attentionAlias(attentionAliasRuntimeDNSPacket)
	}
	if strings.Contains(haystack, "dns") {
		return attentionAlias(attentionAliasRuntimeDNS)
	}
	if strings.Contains(haystack, "tun") && !tunnelClient {
		return attentionAlias(attentionAliasRuntimeTUN, attentionAliasTarget(target))
	}
	if strings.TrimSpace(target) == "" || target == "sing-box" {
		return attentionAlias(attentionAliasRuntimeGeneric)
	}
	return attentionAlias(attentionAliasRuntimeTarget, attentionAliasTarget(target))
}

// clientIsTunnel reports whether target names a configured type=tunnel client
// (Cisco/OpenVPN/WireGuard). Drives CTA selection: proxy-mode advice must not
// be offered for clients that have no proxy mode.
func (m model) clientIsTunnel(name string) bool {
	if m.cfg == nil {
		return false
	}
	spec, ok := m.cfg.Clients[strings.TrimSpace(name)]
	return ok && spec.Type == config.TypeTunnel
}

// runtimeAlertIsLoopbackLeak matches a leakwatch finding (Field prefix
// "runtime.leak."): traffic is leaving the machine outside pilot routing right
// now, or the door that would let it is standing open.
//
// It outranks a generic runtime note because it is not a risk but an ongoing
// fact about the user's traffic, and because the user cannot see it anywhere
// else: the offending application looks perfectly healthy to itself.
func runtimeAlertIsLoopbackLeak(alert events.ConfigFinding) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(alert.Field)), "runtime.leak.")
}

// runtimeAlertIsSystemProxyLeak matches the system-proxy half of the same
// family. It ranks above the per-process leaks: one wrong system proxy
// re-teaches the bypass to EVERY application that reads it, so fixing it fixes
// the others, while fixing one browser leaves the setting in place.
func runtimeAlertIsSystemProxyLeak(alert events.ConfigFinding) bool {
	return strings.EqualFold(strings.TrimSpace(alert.Field), "runtime.leak.sysproxy")
}

// underlayAlertIsResourceLeak matches the proxyhealth finding
// (Field "runtime.underlay.<client>.resource_leak"): the underlay core is over
// its thread/handle ceiling.
func underlayAlertIsResourceLeak(alert events.ConfigFinding) bool {
	field := strings.ToLower(strings.TrimSpace(alert.Field))
	return strings.HasPrefix(field, "runtime.underlay.") && strings.HasSuffix(field, ".resource_leak")
}

// underlayAlertIsUpstreamRejects matches the B73 burst finding
// (Field "underlay:<client>:rejects"): sing-box's socks5 requests to that
// underlay are being refused.
func underlayAlertIsUpstreamRejects(alert events.ConfigFinding) bool {
	field := strings.ToLower(strings.TrimSpace(alert.Field))
	return strings.HasPrefix(field, "underlay:") && strings.HasSuffix(field, ":rejects")
}

// underlayAlertIsListenerFlap matches the proxyhealth flap finding
// (Field "runtime.underlay.<client>.listener_flap"): the underlay's local
// listener keeps dropping out and coming back, so every app routed through it
// blinks even though each individual gap self-heals.
func underlayAlertIsListenerFlap(alert events.ConfigFinding) bool {
	field := strings.ToLower(strings.TrimSpace(alert.Field))
	return strings.HasPrefix(field, "runtime.underlay.") && strings.HasSuffix(field, ".listener_flap")
}

// runtimeAlertIsEgressBridgeFailClosed matches the watchdog's own HTTP-CONNECT
// front refusing its consumers. The Field literal mirrors
// egressbridge.FailClosedField; it is spelled out rather than imported for the
// same reason the underlay predicates above spell theirs out — the UI does not
// take a dependency on every package that can raise a finding.
func runtimeAlertIsEgressBridgeFailClosed(alert events.ConfigFinding) bool {
	return strings.EqualFold(strings.TrimSpace(alert.Field), "runtime.egress_bridge.fail_closed")
}

// runtimeAlertIsEgressBridgeListener matches the orchestrator's bridge
// supervisor reporting that the listener itself is down (bind failed / serve
// exited). Field literal mirrors orchestrator.egressBridgeAlertField.
func runtimeAlertIsEgressBridgeListener(alert events.ConfigFinding) bool {
	return strings.EqualFold(strings.TrimSpace(alert.Field), "runtime.egress_bridge.listener")
}

// runtimeAlertIsTUNTCPPlane matches the runtime TUN TCP-plane watcher (B133
// detect). Field literal mirrors orchestrator.tunPlaneAlertField.
func runtimeAlertIsTUNTCPPlane(alert events.ConfigFinding) bool {
	return strings.EqualFold(strings.TrimSpace(alert.Field), "runtime.tun.tcp_plane")
}

// runtimeAlertIsHelperAbandoned matches a helper process the pilot killed and
// stopped waiting for (cmd/watchdog/abandon.go, Field abandonAlertField).
func runtimeAlertIsHelperAbandoned(alert events.ConfigFinding) bool {
	return strings.EqualFold(strings.TrimSpace(alert.Field), "runtime.host.process_abandoned")
}

// runtimeAlertIsEgressFailing matches the orchestrator's outbound-failure alarm
// (orchestrator/egress_alarm.go, Field literal egressAlarmField): apps are
// failing to reach hosts and no client-level finding explains it.
func runtimeAlertIsEgressFailing(alert events.ConfigFinding) bool {
	return strings.EqualFold(strings.TrimSpace(alert.Field), "runtime.egress.failing")
}

// runtimeAlertIsClientNeedsUser matches the hold alert of the failure policy
// (activator.needsUserFinding): "runtime.client.<name>.needs_user".
func runtimeAlertIsClientNeedsUser(alert events.ConfigFinding) bool {
	field := strings.ToLower(strings.TrimSpace(alert.Field))
	return strings.HasPrefix(field, "runtime.client.") && strings.HasSuffix(field, ".needs_user")
}

// clientNeedsUserAlert returns the standing hold alert of a client, if any.
func (m model) clientNeedsUserAlert(client string) (events.ConfigFinding, bool) {
	for _, alert := range m.runtimeAlerts {
		if alert.Level >= cfgLevelWarn && runtimeAlertIsClientNeedsUser(alert) &&
			strings.EqualFold(strings.TrimSpace(alert.Client), strings.TrimSpace(client)) {
			return alert, true
		}
	}
	return events.ConfigFinding{}, false
}

func (m model) hasClientRow(client string) bool {
	for _, c := range m.clients {
		if strings.EqualFold(c.Name, strings.TrimSpace(client)) {
			return true
		}
	}
	return false
}

// runtimeAlertIsUplinkOffline matches the orchestrator's "no internet uplink"
// finding (internal/uplink verdict, Field events.FieldUplinkOffline).
func runtimeAlertIsUplinkOffline(alert events.ConfigFinding) bool {
	return strings.EqualFold(strings.TrimSpace(alert.Field), events.FieldUplinkOffline)
}

// runtimeAlertIsProxyStalled is the "socket listens, nobody accepts" form of the
// proxy-down finding. Matched on Field first (per .claude/rules/ui-attention.md)
// and then on the one phrase the activator uses for it.
func runtimeAlertIsProxyStalled(alert events.ConfigFinding) bool {
	if !runtimeAlertIsProxyDown(alert) {
		return false
	}
	haystack := strings.ToLower(alert.Message + " " + alert.Suggestion)
	return strings.Contains(haystack, "stopped accepting")
}

// underlayAlertIsDegraded is the escalated form: proxyhealth raises the leak
// finding to SevError once the same underlay is ALSO refusing upstream
// connections, which is the point where the user's traffic is already broken.
func underlayAlertIsDegraded(alert events.ConfigFinding) bool {
	return underlayAlertIsResourceLeak(alert) && alert.Level >= events.SevError
}

// runtimeAlertIsUnderlayIssue reports whether the finding is one of the
// underlay-health surfaces (resource leak, upstream rejects, listener flap).
// Used for ranking (an underlay that is failing is
// closer to "my traffic is broken" than a generic runtime note).
func runtimeAlertIsUnderlayIssue(alert events.ConfigFinding) bool {
	return underlayAlertIsResourceLeak(alert) || underlayAlertIsUpstreamRejects(alert) ||
		underlayAlertIsListenerFlap(alert)
}

func runtimeAlertIsProxyDown(alert events.ConfigFinding) bool {
	haystack := strings.ToLower(alert.Field + " " + alert.Message + " " + alert.Suggestion)
	return strings.Contains(haystack, "proxy_down") ||
		strings.Contains(haystack, "proxy port") && strings.Contains(haystack, "not reachable")
}

func runtimeAlertIsProxyTransport(alert events.ConfigFinding) bool {
	haystack := strings.ToLower(alert.Field + " " + alert.Message + " " + alert.Suggestion)
	return strings.Contains(haystack, "proxy_transport") ||
		strings.Contains(haystack, "proxy transport")
}

func runtimeAlertIsProxyIssue(alert events.ConfigFinding) bool {
	return runtimeAlertIsProxyDown(alert) || runtimeAlertIsProxyTransport(alert)
}

func runtimeAlertIsDNSOwner(alert events.ConfigFinding) bool {
	return strings.TrimSpace(strings.ToLower(alert.Field)) == "dns.owner"
}

func runtimeAlertIsRouteOwnership(alert events.ConfigFinding) bool {
	haystack := strings.ToLower(alert.Field + " " + alert.Message + " " + alert.Suggestion)
	return strings.TrimSpace(alert.Field) == "routes.default" ||
		strings.Contains(haystack, "default route") && strings.Contains(haystack, "owner")
}

func runtimeFindingTriggersStabilization(alert events.ConfigFinding) bool {
	haystack := strings.ToLower(alert.Field + " " + alert.Message + " " + alert.Suggestion)
	return runtimeAlertIsProxyIssue(alert) ||
		runtimeAlertIsRouteOwnership(alert) ||
		strings.TrimSpace(strings.ToLower(alert.Field)) == "dns.owner" ||
		(strings.HasPrefix(strings.ToLower(strings.TrimSpace(alert.Field)), "clients.") &&
			strings.Contains(haystack, "tun"))
}

func isPreRoutingFinding(f events.ConfigFinding) bool {
	field := strings.ToLower(strings.TrimSpace(f.Field))
	return field == "routing.preflight.openvpn_bootstrap" ||
		strings.HasPrefix(field, "routing.preflight.")
}

func clientAttentionAlias(c ClientRow, state events.Kind, defaultClient string, refs map[string]bool) string {
	name := attentionAliasTarget(c.Name)
	if c.Name == defaultClient {
		if state == events.Frozen {
			return attentionAlias(attentionAliasClientDefaultFrozen, name)
		}
		return attentionAlias(attentionAliasClientDefaultDown, name)
	}
	if refs[c.Name] {
		if state == events.Frozen {
			return attentionAlias(attentionAliasClientRouteFrozen, name)
		}
		return attentionAlias(attentionAliasClientRouteDown, name)
	}
	if isUserRunBy(c.RunBy) {
		if state == events.Frozen {
			return attentionAlias(attentionAliasClientUserFrozen, name)
		}
		return attentionAlias(attentionAliasClientUserDown, name)
	}
	if state == events.Frozen {
		return attentionAlias(attentionAliasClientManagedFrozen, name)
	}
	return attentionAlias(attentionAliasClientManagedDown, name)
}

func attentionAlias(key string, args ...any) string {
	tmpl := attentionAliasText[key]
	if strings.TrimSpace(tmpl) == "" {
		tmpl = attentionAliasText[attentionAliasRuntimeGeneric]
	}
	if len(args) > 0 {
		return normalizeAttentionAlias(fmt.Sprintf(tmpl, args...))
	}
	return normalizeAttentionAlias(tmpl)
}

func normalizeAttentionAlias(s string) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if s == "" {
		s = attentionAliasText[attentionAliasRuntimeGeneric]
	}
	if runeLen(s) <= attentionAliasMax {
		return s
	}
	return abbreviateMiddle(s, attentionAliasMax)
}

func attentionAliasTarget(s string) string {
	s = strings.Join(strings.Fields(strings.TrimSpace(s)), " ")
	if s == "" {
		return "client"
	}
	if runeLen(s) <= attentionAliasTargetMax {
		return s
	}
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ' '
	})
	if len(parts) >= 2 {
		candidate := parts[0] + "-" + parts[len(parts)-1]
		if runeLen(candidate) <= attentionAliasTargetMax {
			return candidate
		}
	}
	return abbreviateMiddle(s, attentionAliasTargetMax)
}

func abbreviateMiddle(s string, max int) string {
	r := []rune(s)
	if max <= 0 {
		return ""
	}
	if len(r) <= max {
		return s
	}
	if max <= 3 {
		return string(r[:max])
	}
	head := (max - 3) / 2
	tail := max - 3 - head
	return string(r[:head]) + "..." + string(r[len(r)-tail:])
}

func runeLen(s string) int {
	return len([]rune(s))
}
