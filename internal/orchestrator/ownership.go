package orchestrator

import (
	"context"
	"strings"
	"time"

	"singbox-watchdog/internal/clientmeta"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/routediag"
)

const (
	ownershipCheckInterval = 10 * time.Second
)

var liveOwnershipSnapshot = routediag.LiveSnapshot

// startOwnershipMonitorLoop runs the route/DNS-ownership monitor. It returns
// the profile-update channel siblings (probe, egress-audit, egress-visibility)
// expose so the main loop can push the new profile on CmdSwitchProfile /
// CmdReloadProfile. Without this update channel the monitor kept enriching
// findings against the *initial* profile's client list — proxyTransitions.mark
// then targeted the wrong client, distorting port-degradation suppression
// downstream (B63).
func (o *Orchestrator) startOwnershipMonitorLoop(ctx context.Context, profile string) profileUpdates {
	if o.cfg() == nil || o.cfg().SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		return nil
	}
	updates := newProfileUpdates()
	go func() {
		ticker := time.NewTicker(ownershipCheckInterval)
		defer ticker.Stop()
		state := newOwnershipMonitorState()
		active := profile
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-updates:
				if p != "" {
					active = p
				}
			case <-o.arbiterResetCh:
				state.resetArbitration()
			case <-ticker.C:
				snap, snapErr := liveOwnershipSnapshot(ctx, 3*time.Second)
				status := o.ownershipStatusFromSnapshot(active, snap, snapErr)
				o.emitRouteOwnershipFindings(status, state)
				o.emitAlertOnlyOwnershipFindingsForProfile(status, state, active)
				if snapErr == nil {
					o.arbitrate(ctx, active, status, snap, state)
				}
			}
		}
	}()
	return updates
}

type ownershipMonitorState struct {
	routeActive      map[string]events.ConfigFinding
	alertOnlyPending map[string]int
	alertOnlyActive  map[string]events.ConfigFinding

	// Route-arbitration (B49) bookkeeping, monitor-goroutine-local:
	// consecutive-conflict streak and the highest tier already applied, both
	// keyed by ownershipFindingKey.
	routeConflictStreak map[string]int
	arbitrationStage    map[string]int

	// lastArbRestart rate-limits arbRestart across conflict episodes.
	// Deliberately NOT cleared by resetArbitration: the reset fires after
	// every sing-box restart — including the one arbRestart itself caused —
	// and a recovery action must never reset its own rate limit (B16
	// pre-condition 4). Net effect: at most one arbitration-driven restart
	// per arbRestartMinInterval, even for a persisting conflict.
	lastArbRestart time.Time

	// arbPausedOffline: arbitration is paused for a missing uplink and has
	// said so once this outage.
	arbPausedOffline bool
}

func newOwnershipMonitorState() *ownershipMonitorState {
	return &ownershipMonitorState{
		routeActive:         map[string]events.ConfigFinding{},
		alertOnlyPending:    map[string]int{},
		alertOnlyActive:     map[string]events.ConfigFinding{},
		routeConflictStreak: map[string]int{},
		arbitrationStage:    map[string]int{},
	}
}

// resetArbitration clears escalation state so a fresh conflict re-escalates
// from tier 1. Called when sing-box restarts (it re-asserts its routes).
func (s *ownershipMonitorState) resetArbitration() {
	s.routeConflictStreak = map[string]int{}
	s.arbitrationStage = map[string]int{}
}

func (s *ownershipMonitorState) markRoute(f events.ConfigFinding) bool {
	key := ownershipFindingKey(f)
	if existing, ok := s.routeActive[key]; ok && sameOwnershipFinding(existing, f) {
		return false
	}
	s.routeActive[key] = f
	return true
}

func (s *ownershipMonitorState) markAlertOnly(f events.ConfigFinding) bool {
	key := ownershipFindingKey(f)
	if existing, ok := s.alertOnlyActive[key]; ok {
		if sameOwnershipFinding(existing, f) {
			return false
		}
		s.alertOnlyActive[key] = f
		return true
	}
	s.alertOnlyPending[key]++
	if s.alertOnlyPending[key] < 2 {
		return false
	}
	delete(s.alertOnlyPending, key)
	s.alertOnlyActive[key] = f
	return true
}

func (s *ownershipMonitorState) clearRoute() {
	s.routeActive = map[string]events.ConfigFinding{}
}

func (s *ownershipMonitorState) clearAlertOnly() {
	s.alertOnlyPending = map[string]int{}
	s.alertOnlyActive = map[string]events.ConfigFinding{}
}

func (s *ownershipMonitorState) clearInactiveRoutes(current map[string]events.ConfigFinding) []events.ConfigFinding {
	cleared := make([]events.ConfigFinding, 0)
	for key, f := range s.routeActive {
		if _, ok := current[key]; ok {
			continue
		}
		delete(s.routeActive, key)
		cleared = append(cleared, ownershipClearFinding(f))
	}
	return cleared
}

func (s *ownershipMonitorState) clearInactiveAlertOnly(current map[string]events.ConfigFinding) []events.ConfigFinding {
	for key := range s.alertOnlyPending {
		if _, ok := current[key]; ok {
			continue
		}
		delete(s.alertOnlyPending, key)
	}
	cleared := make([]events.ConfigFinding, 0)
	for key, f := range s.alertOnlyActive {
		if _, ok := current[key]; ok {
			continue
		}
		delete(s.alertOnlyActive, key)
		cleared = append(cleared, ownershipClearFinding(f))
	}
	return cleared
}

func ownershipFindingKey(f events.ConfigFinding) string {
	key := strings.ToLower(strings.TrimSpace(f.Field)) + "\x00" +
		strings.ToLower(strings.TrimSpace(f.Client))
	if strings.Trim(key, "\x00 ") == "" {
		return "unknown"
	}
	return key
}

func ownershipFindingSet(findings []events.ConfigFinding) map[string]events.ConfigFinding {
	current := make(map[string]events.ConfigFinding, len(findings))
	for _, f := range findings {
		current[ownershipFindingKey(f)] = f
	}
	return current
}

func uniqueOwnershipFindings(findings []events.ConfigFinding) []events.ConfigFinding {
	out := make([]events.ConfigFinding, 0, len(findings))
	seen := make(map[string]int, len(findings))
	for _, f := range findings {
		key := ownershipFindingKey(f)
		if i, ok := seen[key]; ok {
			out[i] = f
			continue
		}
		seen[key] = len(out)
		out = append(out, f)
	}
	return out
}

func sameOwnershipFinding(a, b events.ConfigFinding) bool {
	return a.Level == b.Level &&
		strings.EqualFold(strings.TrimSpace(a.Field), strings.TrimSpace(b.Field)) &&
		strings.EqualFold(strings.TrimSpace(a.Client), strings.TrimSpace(b.Client)) &&
		strings.TrimSpace(a.Message) == strings.TrimSpace(b.Message) &&
		strings.TrimSpace(a.Suggestion) == strings.TrimSpace(b.Suggestion)
}

func ownershipClearFinding(f events.ConfigFinding) events.ConfigFinding {
	message := "runtime ownership warning cleared"
	suggestion := "runtime condition is no longer observed"
	switch {
	case f.Field == "routes.default":
		message = "sing-box default route ownership conflict cleared"
		suggestion = "routing ownership is back on sing-box"
	case f.Field == "dns.owner":
		message = "OS DNS ownership warning cleared"
		suggestion = "competing VPN-like DNS ownership is no longer observed"
	case strings.HasPrefix(f.Field, "clients.") && strings.HasSuffix(f.Field, ".kind"):
		if strings.TrimSpace(f.Client) != "" {
			message = f.Client + " client-side TUN warning cleared"
		} else {
			message = "client-side TUN warning cleared"
		}
		suggestion = "client-side TUN conflict is no longer observed"
	}
	return events.ConfigFinding{
		Level:      0,
		Field:      f.Field,
		Client:     f.Client,
		Message:    message,
		Suggestion: suggestion,
	}
}

func (o *Orchestrator) currentOwnershipConflict(ctx context.Context, profile string) (string, bool) {
	status := o.currentOwnershipStatus(ctx, profile)
	if !status.hasRouteConflict() {
		return "", false
	}
	return status.routeConflictReason(), true
}

type ownershipStatus struct {
	routeFindings     []events.ConfigFinding
	alertOnlyFindings []events.ConfigFinding
}

func (s ownershipStatus) hasRouteConflict() bool {
	return len(s.routeFindings) > 0
}

func (s ownershipStatus) hasAlertOnlyConflict() bool {
	return len(s.alertOnlyFindings) > 0
}

func (s ownershipStatus) routeConflictReason() string {
	reasons := make([]string, 0, len(s.routeFindings))
	for _, f := range s.routeFindings {
		reasons = append(reasons, f.Message)
	}
	return strings.Join(reasons, "; ")
}

func (s ownershipStatus) alertOnlyReason() string {
	reasons := make([]string, 0, len(s.alertOnlyFindings))
	for _, f := range s.alertOnlyFindings {
		reasons = append(reasons, f.Message)
	}
	return strings.Join(reasons, "; ")
}

func (o *Orchestrator) currentOwnershipStatus(ctx context.Context, profile string) ownershipStatus {
	snap, err := liveOwnershipSnapshot(ctx, 3*time.Second)
	return o.ownershipStatusFromSnapshot(profile, snap, err)
}

// ownershipStatusFromSnapshot derives the ownership status from an already
// taken snapshot, so the monitor loop can reuse one snapshot for both
// detection and arbitration (avoids a stale second read — plan R7).
func (o *Orchestrator) ownershipStatusFromSnapshot(profile string, snap routediag.Snapshot, err error) ownershipStatus {
	if err != nil {
		return ownershipStatus{routeFindings: []events.ConfigFinding{{
			Level:      routediag.LevelWarn,
			Field:      "routes.default",
			Message:    "route/DNS ownership snapshot failed: " + err.Error(),
			Suggestion: "run from an elevated shell and refresh diagnostics; automatic restart is not performed",
		}}}
	}
	findings := append(routediag.Analyze(o.cfg(), profile, snap),
		routediag.AnalyzeRoleConflicts(o.cfg(), profile, snap.Adapters)...)
	var status ownershipStatus
	for _, f := range findings {
		if f.Level < routediag.LevelWarn {
			continue
		}
		switch f.Field {
		case "routes.default":
			status.routeFindings = append(status.routeFindings, o.enrichOwnershipFinding(profile, ownershipFindingFromRouteDiag(f)))
		case "dns.owner":
			status.alertOnlyFindings = append(status.alertOnlyFindings, o.enrichOwnershipFinding(profile, ownershipFindingFromRouteDiag(f)))
		default:
			if strings.HasPrefix(f.Field, "clients.") && strings.HasSuffix(f.Field, ".kind") {
				status.alertOnlyFindings = append(status.alertOnlyFindings, o.enrichOwnershipFinding(profile, ownershipFindingFromRouteDiag(f)))
			}
		}
	}
	return status
}

func ownershipFindingFromRouteDiag(f routediag.Finding) events.ConfigFinding {
	return events.ConfigFinding{
		Level:      events.Severity(f.Level), // routediag.Finding.Level shares the 0/1/2 scale
		Field:      f.Field,
		Message:    f.Message,
		Suggestion: f.Suggestion,
		Client:     f.Client,
	}
}

func (o *Orchestrator) enrichOwnershipFinding(profile string, f events.ConfigFinding) events.ConfigFinding {
	if strings.HasPrefix(f.Field, "clients.") && strings.HasSuffix(f.Field, ".kind") && strings.TrimSpace(f.Client) != "" && o.cfg() != nil {
		if spec, ok := o.cfg().Clients[f.Client]; ok && spec.Type == config.TypeProxy && clientmeta.ProxyKindMayHaveClientTUN(spec.Kind) {
			f.Suggestion = clientmeta.ProxyTUNOffSuggestion(f.Client, spec, "")
		}
		return f
	}
	if f.Field == "dns.owner" && o.cfg() != nil {
		client := o.proxyClientForOwnershipText(profile, f.Message)
		if client == "" {
			return f
		}
		f.Client = client
		if spec, ok := o.cfg().Clients[client]; ok {
			f.Message = clientmeta.ProxyDNSOwnershipIssue(client, spec)
			f.Suggestion = clientmeta.ProxyDNSOwnershipSuggestion(client, spec)
		}
		return f
	}
	if f.Field != "routes.default" {
		return f
	}
	client := o.proxyClientForOwnershipText(profile, f.Message)
	if client == "" {
		return f
	}
	f.Client = client
	if o.cfg() != nil {
		if spec, ok := o.cfg().Clients[client]; ok {
			f.Suggestion = clientmeta.ProxyRouteOwnershipSuggestion(client, spec)
		}
	}
	return f
}

func (o *Orchestrator) markProxyTransitionCandidates(profile string, f events.ConfigFinding, now time.Time) {
	if o.proxyTransitions == nil || o.cfg() == nil {
		return
	}
	if f.Client != "" && strings.HasPrefix(f.Field, "clients.") && strings.HasSuffix(f.Field, ".kind") {
		o.proxyTransitions.mark(f.Client, now)
		return
	}
	if f.Field != "dns.owner" {
		return
	}
	for _, client := range o.proxyClientsForOwnershipText(profile, f.Message) {
		o.proxyTransitions.mark(client, now)
	}
}

func (o *Orchestrator) proxyClientForOwnershipText(profile, text string) string {
	matches := o.proxyClientsForOwnershipText(profile, text)
	if len(matches) == 0 {
		return ""
	}
	return matches[0]
}

func (o *Orchestrator) proxyClientsForOwnershipText(profile, text string) []string {
	text = strings.ToLower(text)
	cfg := o.cfg() // one snapshot per lookup (B119)
	if strings.TrimSpace(profile) == "" && cfg != nil {
		profile = cfg.DefaultProfile
	}
	var out []string
	for _, name := range o.activeProfileProxyClients(profile) {
		if cfg == nil {
			break
		}
		spec := cfg.Clients[name]
		for _, needle := range clientmeta.TextNeedles(name, spec) {
			if needle != "" && strings.Contains(text, needle) {
				out = append(out, name)
				break
			}
		}
	}
	return out
}

func (o *Orchestrator) activeProfileProxyClients(profile string) []string {
	cfg := o.cfg() // one snapshot: profile members and specs must agree (B119)
	if cfg == nil {
		return nil
	}
	if strings.TrimSpace(profile) == "" {
		profile = cfg.DefaultProfile
	}
	var out []string
	for _, name := range cfg.Profiles[profile] {
		spec, ok := cfg.Clients[name]
		if !ok || spec.Type != config.TypeProxy {
			continue
		}
		out = append(out, name)
	}
	return out
}

func (o *Orchestrator) emitRouteOwnershipFindings(status ownershipStatus, state *ownershipMonitorState) {
	findings := uniqueOwnershipFindings(status.routeFindings)
	current := ownershipFindingSet(findings)
	for _, f := range findings {
		if !state.markRoute(f) {
			continue
		}
		if strings.TrimSpace(f.Suggestion) == "" {
			f.Suggestion = "inspect the competing VPN/TUN owner; no automatic sing-box restart is performed"
		}
		o.emitRuntimeAlert(f)
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, f.Client,
			"OS route/DNS ownership conflict observed ("+f.Message+"); no automatic restart performed")
	}
	for _, f := range state.clearInactiveRoutes(current) {
		o.emitRuntimeAlert(f)
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, f.Client, f.Message)
	}
}

func (o *Orchestrator) emitAlertOnlyOwnershipFindings(status ownershipStatus, state *ownershipMonitorState) {
	o.emitAlertOnlyOwnershipFindingsForProfile(status, state, "")
}

func (o *Orchestrator) emitAlertOnlyOwnershipFindingsForProfile(status ownershipStatus, state *ownershipMonitorState, profile string) {
	enriched := make([]events.ConfigFinding, 0, len(status.alertOnlyFindings))
	for _, f := range status.alertOnlyFindings {
		enriched = append(enriched, o.enrichOwnershipFinding(profile, f))
	}
	findings := uniqueOwnershipFindings(enriched)
	current := ownershipFindingSet(findings)
	for _, f := range findings {
		o.markProxyTransitionCandidates(profile, f, time.Now())
		if !state.markAlertOnly(f) {
			continue
		}
		if strings.TrimSpace(f.Suggestion) == "" {
			f.Suggestion = "inspect competing client-side DNS/TUN if this is unexpected; no automatic sing-box restart is performed"
		}
		o.emitRuntimeAlert(f)
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, f.Client,
			"OS route/DNS ownership warning observed ("+f.Message+"); no automatic restart performed")
	}
	for _, f := range state.clearInactiveAlertOnly(current) {
		o.emitRuntimeAlert(f)
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, f.Client, f.Message)
	}
}

func (o *Orchestrator) emitRuntimeAlert(f events.ConfigFinding) {
	o.bus.Publish(events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: f})
}
