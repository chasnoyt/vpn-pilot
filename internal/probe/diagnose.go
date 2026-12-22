package probe

import (
	"fmt"
	"strings"

	"singbox-watchdog/internal/events"
)

// DiagnoseTrace turns a TraceURLResult into a single root-cause verdict.
//
// It is PURE and observation-only: it reads only the steps TraceURL already
// produced — no extra probing, no state. The goal is to answer "why doesn't
// this URL open?" offline, in one line, by classifying the first step that
// broke (steps are appended in execution order: parse → policy → client →
// dns → os route → tcp → request) and enriching it with the route-owner
// signal when present.
//
// Returns (category, summary): category is a stable machine-readable class for
// the UI / tests; summary is a human-facing English sentence matching the TUI.
func DiagnoseTrace(r events.TraceURLResult) (category, summary string) {
	// Route-ownership is a contributing factor, not a terminal step: the trace
	// continues past an "os route" WARN. Capture it to enrich a later failure.
	routeOwnerWarn := ""
	for _, s := range r.Steps {
		if s.Name == "os route" && s.Status == events.TraceStepWarn {
			routeOwnerWarn = strings.TrimSpace(s.Detail)
		}
	}

	var firstErr *events.TraceURLStep
	for i := range r.Steps {
		if r.Steps[i].Status == events.TraceStepError {
			firstErr = &r.Steps[i]
			break
		}
	}

	client := r.Client
	if client == "" {
		client = humanTraceOutbound(r.Outbound)
	}

	if firstErr == nil {
		// No hard failure — distinguish intentional block / degraded resource
		// / clean success.
		for _, s := range r.Steps {
			if s.Name == "network" && s.Status == events.TraceStepSkipped && strings.Contains(s.Detail, "block") {
				return "PolicyBlock", "blocked by a routing rule (outbound=block) — this URL is intentionally not routed"
			}
			if s.Name == "request" && s.Status == events.TraceStepWarn {
				return "ResourceDegraded", "reached the server but it returned 5xx — the resource itself is unhealthy; routing is fine"
			}
		}
		return "OK", "policy and reachability look healthy end-to-end"
	}

	switch firstErr.Name {
	case "parse":
		return "BadURL", "the URL could not be parsed: " + strings.TrimSpace(firstErr.Error)
	case "client":
		if strings.Contains(firstErr.Detail, "not in active profile") {
			return "ClientMissing", fmt.Sprintf("routing sends this host through %q, which is not in the active profile %q", r.Client, r.Profile)
		}
		return "ClientChannelDown", fmt.Sprintf("the underlay client %q is down — its local proxy port / tunnel adapter did not accept the probe; fix that client before this URL can work", client)
	case "dns":
		return "DNSResolveFailed", "DNS resolution failed for the host — the split-DNS server for this domain may be unreachable or not configured"
	case "tcp":
		if routeOwnerWarn != "" {
			return "RouteOwnerWrong", fmt.Sprintf("TCP did not connect and the OS default route is not sing-box's TUN (%s) — a competing adapter likely hijacked routing; should clear once sing-box owns the default route again", routeOwnerWarn)
		}
		return "TCPBlocked", "the host did not accept a TCP connection — a firewall/WFP layer (strict_route) may be blocking it, or the resource is down"
	case "request":
		return "RequestFailed", "TCP connected but the HTTP request failed — likely a TLS handshake, proxy, or server-side problem rather than routing"
	default:
		return "Failed", fmt.Sprintf("%s step failed: %s", firstErr.Name, strings.TrimSpace(firstErr.Error))
	}
}
