package probe

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/routediag"
)

// TraceURL explains the supervisor's routing policy for one URL and then runs
// a small reachability chain. It is deliberately observation-only: failures are
// returned as steps for the UI and never feed back into activator state.
func TraceURL(ctx context.Context, cfg *config.Config, profile, raw string) (result events.TraceURLResult) {
	// Populate the root-cause verdict from the final step set, whichever
	// return path we take. DiagnoseTrace is pure (no extra probing).
	defer func() {
		result.DiagnosisCategory, result.Diagnosis = DiagnoseTrace(result)
	}()
	now := time.Now()
	result = events.TraceURLResult{
		URL:     strings.TrimSpace(raw),
		Profile: profile,
		At:      now,
	}
	if result.Profile == "" && cfg != nil {
		result.Profile = cfg.DefaultProfile
	}

	u, host, target, err := normalizeTraceTarget(result.URL)
	if err != nil {
		result.Steps = append(result.Steps, traceStep("parse", events.TraceStepError, "", err))
		return result
	}
	result.URL = u.String()
	result.Target = target
	result.Steps = append(result.Steps, traceStep("parse", events.TraceStepOK, result.URL, nil))

	pred := PredictPath(cfg, result.Profile, host)
	result.Outbound = pred.Outbound
	result.Client = pred.Client
	result.Steps = append(result.Steps, traceStep("policy", events.TraceStepOK, pred.RouteDetail, nil))

	if pred.Outbound == "block" {
		result.Steps = append(result.Steps, traceStep("network", events.TraceStepSkipped, "blocked by routing policy", nil))
		return result
	}
	if result.Client != "" {
		spec, ok := activeClientSpec(cfg, result.Profile, result.Client)
		if !ok {
			result.Steps = append(result.Steps, traceStep("client", events.TraceStepError,
				fmt.Sprintf("%q is not in active profile %q", result.Client, result.Profile), nil))
			result.Steps = append(result.Steps, traceStep("request", events.TraceStepSkipped, "target client is unavailable in this profile", nil))
			return result
		}
		result.Steps = append(result.Steps, probeClientSurface(ctx, result.Client, spec, target, traceTimeout(cfg)))
		if last := result.Steps[len(result.Steps)-1]; last.Status == events.TraceStepError {
			result.Steps = append(result.Steps, traceStep("request", events.TraceStepSkipped, "client readiness signal failed", nil))
			return result
		}
	}

	if ip := net.ParseIP(host); ip == nil {
		if err := lookup(ctx, host, traceTimeout(cfg)); err != nil {
			result.Steps = append(result.Steps, traceStep("dns", events.TraceStepError, "lookup "+host, err))
			result.Steps = append(result.Steps, traceStep("request", events.TraceStepSkipped, "DNS lookup failed", nil))
			return result
		}
		result.Steps = append(result.Steps, traceStep("dns", events.TraceStepOK, "resolved "+host, nil))
	} else {
		result.Steps = append(result.Steps, traceStep("dns", events.TraceStepSkipped, "target is an IP literal", nil))
	}

	result.Steps = append(result.Steps, routeOwnerStep(ctx, cfg, traceTimeout(cfg)))
	if err := tcpDial(ctx, target, traceTimeout(cfg), nil); err != nil {
		result.Steps = append(result.Steps, traceStep("tcp", events.TraceStepError, "connect "+target, err))
		result.Steps = append(result.Steps, traceStep("request", events.TraceStepSkipped, "TCP connection failed", nil))
		return result
	}
	result.Steps = append(result.Steps, traceStep("tcp", events.TraceStepOK, "connected "+target, nil))

	status, err := httpsProbe(ctx, result.URL, traceTimeout(cfg), nil)
	if err != nil {
		result.Steps = append(result.Steps, traceStep("request", events.TraceStepError, "HTTP request", err))
		return result
	}
	level := events.TraceStepOK
	if status >= 500 {
		level = events.TraceStepWarn
	}
	result.Steps = append(result.Steps, traceStep("request", level, fmt.Sprintf("HTTP status %d", status), nil))
	return result
}

func normalizeTraceTarget(raw string) (*url.URL, string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, "", "", fmt.Errorf("URL is empty")
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, "", "", err
	}
	if u.Host == "" {
		return nil, "", "", fmt.Errorf("URL host is empty")
	}
	host := strings.Trim(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return nil, "", "", fmt.Errorf("URL host is empty")
	}
	port := u.Port()
	if port == "" {
		switch u.Scheme {
		case "http":
			port = "80"
		default:
			port = "443"
			if u.Scheme == "" {
				u.Scheme = "https"
			}
		}
	}
	return u, host, net.JoinHostPort(host, port), nil
}

// explainRoute is kept as a thin alias over PredictPath for the legacy test
// surface. New callers should use PredictPath directly; the manual-mode
// detail string differs slightly here for backwards compatibility with the
// pre-refactor message.
func explainRoute(cfg *config.Config, profile, host string) (string, string) {
	pred := PredictPath(cfg, profile, host)
	if pred.ManualMode {
		return "manual", "manual config mode: supervisor does not interpret user-owned sing-box JSON route policy"
	}
	return pred.Outbound, pred.RouteDetail
}

func routeRuleMatches(match config.RouteMatch, host string) bool {
	hasURLMatcher := len(match.DomainSuffix) > 0 || len(match.IPCidr) > 0
	if !hasURLMatcher {
		return false
	}
	if len(match.DomainSuffix) > 0 && domainSuffixMatches(host, match.DomainSuffix) {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	for _, raw := range match.IPCidr {
		_, n, err := net.ParseCIDR(strings.TrimSpace(raw))
		if err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func domainSuffixMatches(host string, suffixes []string) bool {
	host = strings.Trim(strings.ToLower(host), ".")
	for _, suffix := range suffixes {
		s := strings.Trim(strings.ToLower(strings.TrimSpace(suffix)), ".")
		s = strings.TrimPrefix(s, "*.")
		if s == "" {
			continue
		}
		if host == s || strings.HasSuffix(host, "."+s) {
			return true
		}
	}
	return false
}

func routeMatchForTrace(match config.RouteMatch) string {
	switch {
	case len(match.DomainSuffix) > 0:
		return "domain " + strings.Join(match.DomainSuffix, ",")
	case len(match.IPCidr) > 0:
		return "ip " + strings.Join(match.IPCidr, ",")
	default:
		return "URL-compatible match"
	}
}

func fallbackOutbound(cfg *config.Config, profile string) string {
	members := profileMembersForTrace(cfg, profile)
	for _, name := range members {
		if cfg.Clients[name].Type == config.TypeTunnel {
			return "via:" + name
		}
	}
	for _, name := range members {
		if cfg.Clients[name].Type == config.TypeProxy {
			return "via:" + name
		}
	}
	return "direct"
}

func profileMembersForTrace(cfg *config.Config, profile string) []string {
	if cfg == nil {
		return nil
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	return cfg.Profiles[profile]
}

func activeClientSpec(cfg *config.Config, profile, name string) (config.ClientSpec, bool) {
	if cfg == nil {
		return config.ClientSpec{}, false
	}
	for _, member := range profileMembersForTrace(cfg, profile) {
		if member == name {
			spec, ok := cfg.Clients[name]
			return spec, ok
		}
	}
	return config.ClientSpec{}, false
}

func clientFromOutbound(out string) string {
	if strings.HasPrefix(out, "via:") {
		return strings.TrimPrefix(out, "via:")
	}
	return ""
}

func normalizeOutbound(out string) string {
	out = strings.TrimSpace(out)
	if out == "" {
		return ""
	}
	switch out {
	case "direct", "block":
		return out
	}
	if strings.HasPrefix(out, "via:") {
		return out
	}
	return "via:" + out
}

func humanTraceOutbound(out string) string {
	switch out {
	case "", "direct":
		return "direct"
	case "block":
		return "block"
	}
	return strings.TrimPrefix(out, "via:")
}

func probeClientSurface(ctx context.Context, name string, spec config.ClientSpec, target string, timeout time.Duration) events.TraceURLStep {
	switch spec.Type {
	case config.TypeProxy:
		proxyAddr := "127.0.0.1:" + strconv.Itoa(spec.Port)
		if err := proxyConnect(ctx, proxyAddr, target, timeout); err != nil {
			return traceStep("client", events.TraceStepError, fmt.Sprintf("%s proxy %s -> %s", name, proxyAddr, target), err)
		}
		return traceStep("client", events.TraceStepOK, fmt.Sprintf("%s proxy reached %s", name, target), nil)
	case config.TypeTunnel:
		localIP, err := adapterIP(spec.Adapter)
		if err != nil {
			return traceStep("client", events.TraceStepError, fmt.Sprintf("%s adapter %q", name, spec.Adapter), err)
		}
		if err := tcpDial(ctx, target, timeout, &net.TCPAddr{IP: localIP}); err != nil {
			return traceStep("client", events.TraceStepError, fmt.Sprintf("%s adapter-bound %s -> %s", name, localIP, target), err)
		}
		return traceStep("client", events.TraceStepOK, fmt.Sprintf("%s adapter-bound reached %s", name, target), nil)
	default:
		return traceStep("client", events.TraceStepWarn, fmt.Sprintf("%s has unknown type %q", name, spec.Type), nil)
	}
}

func routeOwnerStep(ctx context.Context, cfg *config.Config, timeout time.Duration) events.TraceURLStep {
	snap, err := routediag.LiveSnapshot(ctx, timeout)
	if err != nil {
		return traceStep("os route", events.TraceStepWarn, "default route owner unknown", err)
	}
	best := bestTraceDefaultRoute(snap.DefaultRoutes)
	if best == nil {
		return traceStep("os route", events.TraceStepWarn, "default route owner unknown", nil)
	}
	detail := fmt.Sprintf("default route via %q", best.InterfaceAlias)
	if cfg != nil && cfg.SingBox.TUNInterface != "" && strings.EqualFold(best.InterfaceAlias, cfg.SingBox.TUNInterface) {
		return traceStep("os route", events.TraceStepOK, detail+" (sing-box TUN)", nil)
	}
	return traceStep("os route", events.TraceStepWarn, detail, nil)
}

func bestTraceDefaultRoute(routes []routediag.Route) *routediag.Route {
	var best *routediag.Route
	for i := range routes {
		r := routes[i]
		if r.DestinationPrefix != "0.0.0.0/0" && r.DestinationPrefix != "::/0" {
			continue
		}
		if best == nil || r.TotalMetric() < best.TotalMetric() {
			best = &routes[i]
		}
	}
	return best
}

func traceTimeout(cfg *config.Config) time.Duration {
	if cfg != nil && cfg.Probes.Timeout > 0 {
		return cfg.Probes.Timeout
	}
	return 3 * time.Second
}

func traceStep(name string, status events.TraceStepStatus, detail string, err error) events.TraceURLStep {
	step := events.TraceURLStep{Name: name, Status: status, Detail: detail}
	if err != nil {
		step.Error = err.Error()
	}
	return step
}
