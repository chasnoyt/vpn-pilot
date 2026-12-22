package ui

import (
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/events"
)

func leakAlert(level events.Severity, msg string) events.ConfigFinding {
	return events.ConfigFinding{
		Level:      level,
		Field:      "runtime.underlay.karing.resource_leak",
		Client:     "karing",
		Message:    msg,
		Suggestion: "restart karing to reset the leak; sustained growth commits host memory (~1MB per thread) and can OOM-kill the watchdog",
	}
}

func rejectAlert() events.ConfigFinding {
	return events.ConfigFinding{
		Level:      cfgLevelWarn,
		Field:      "underlay:karing:rejects",
		Client:     "karing",
		Message:    "Karing rejected 12 upstream connections in last 5m",
		Suggestion: "check Karing tunnel/endpoint health",
	}
}

// Regression: the B73 rejection alert says "check Karing tunnel/endpoint
// health", and the generic keyword branch matched "tun" inside "tunnel" — so
// the header chip advised "turn off TUN; keep proxy ON" for a client whose TUN
// is already off and whose actual problem is a refusing core. Field matching
// now runs first.
func TestRuntimeAttentionAlias_UpstreamRejectsIsNotATUNProblem(t *testing.T) {
	got := runtimeAttentionAlias(rejectAlert(), "karing", false)
	if strings.Contains(strings.ToLower(got), "turn off tun") {
		t.Fatalf("alias = %q, want no TUN advice for an upstream-rejection alert", got)
	}
	if got != "karing: restart it — it is rejecting upstream connections" {
		t.Fatalf("alias = %q, want the restart CTA", got)
	}
}

// The resource-leak finding used to land in the generic "runtime action
// needed" bucket even though its own Suggestion already names the action.
func TestRuntimeAttentionAlias_ResourceLeakNamesRestart(t *testing.T) {
	got := runtimeAttentionAlias(leakAlert(cfgLevelWarn, "karing proxy process (PID 35304) is at 2622 threads / 30582 handles"), "karing", false)
	if got != "karing: restart it — its core is leaking threads/handles" {
		t.Fatalf("alias = %q", got)
	}
}

// The escalated form (leaking AND refusing) gets its own, more urgent CTA.
func TestRuntimeAttentionAlias_DegradedUnderlayIsUrgent(t *testing.T) {
	alert := leakAlert(cfgLevelError, "karing proxy process (PID 35304) is at 2622 threads / 30582 handles; it also rejected 32 upstream connections in the last 5m")
	got := runtimeAttentionAlias(alert, "karing", false)
	if got != "karing: restart it now — leaking and refusing traffic" {
		t.Fatalf("alias = %q", got)
	}
}

// Underlay findings drill into the client card, not the Control tab.
func TestRuntimeAttentionNav_UnderlayGoesToClientCard(t *testing.T) {
	tab, client := runtimeAttentionNav(rejectAlert(), "karing")
	if tab != tabDashboard || client != "karing" {
		t.Fatalf("nav = (%v,%q), want (dashboard,karing)", tab, client)
	}
}

func TestUnderlayHealthLine_QuietWhileHealthy(t *testing.T) {
	m := model{underlayResources: []events.UnderlayResourceStat{{
		Client: "karing", PID: 4242, Threads: 34, Handles: 700,
	}}}
	if line := m.renderUnderlayHealthLine(120); line != "" {
		t.Fatalf("line = %q, want silence for a healthy underlay", line)
	}
}

func TestUnderlayHealthLine_DegradedNamesBothFacts(t *testing.T) {
	at := time.Unix(1_000_000, 0)
	stat := events.UnderlayResourceStat{
		Client: "karing", PID: 35304, Threads: 2665, Handles: 31063,
		ThreadsPerHour: 126, HandlesPerHour: 740,
		Since:    at.Add(-41 * time.Hour),
		Over:     true,
		Rejects:  32,
		Degraded: true,
	}
	body := underlayHealthLineBody(stat, at)
	for _, want := range []string{"karing", "2665 threads", "31k handles", "+126 thr/h", "over 41h", "32 upstream rejects/5m", "DEGRADED", "restart karing"} {
		if !strings.Contains(body, want) {
			t.Errorf("line %q misses %q", body, want)
		}
	}
}

// Over the ceiling but still serving traffic: a warning, not an outage.
func TestUnderlayHealthLine_OverThresholdWithoutRejects(t *testing.T) {
	at := time.Unix(1_000_000, 0)
	stat := events.UnderlayResourceStat{
		Client: "karing", PID: 1, Threads: 1600, Handles: 12500,
		ThreadsPerHour: 60, Since: at.Add(-2 * time.Hour), Over: true,
	}
	body := underlayHealthLineBody(stat, at)
	if strings.Contains(body, "DEGRADED") {
		t.Errorf("line %q must not claim an outage without rejections", body)
	}
	if !strings.Contains(body, "over leak threshold") {
		t.Errorf("line %q misses the threshold verdict", body)
	}
}

// A core that is climbing but still under the ceiling is worth a quiet note:
// the leak is visible hours before it crosses a threshold.
func TestUnderlayLineStat_ClimbingUnderThresholdIsReported(t *testing.T) {
	stats := []events.UnderlayResourceStat{
		{Client: "healthy", Threads: 34, Handles: 700},
		{Client: "karing", Threads: 900, Handles: 8000, ThreadsPerHour: underlayGrowthFloor + 1},
	}
	stat, ok := underlayLineStat(stats)
	if !ok || stat.Client != "karing" {
		t.Fatalf("stat = %+v ok=%v, want the climbing underlay", stat, ok)
	}
}

// With several unhealthy underlays the degraded one owns the single line.
func TestUnderlayLineStat_DegradedWinsOverMerelyOver(t *testing.T) {
	stats := []events.UnderlayResourceStat{
		{Client: "v2rayn", Threads: 5000, Handles: 40000, Over: true},
		{Client: "karing", Threads: 2000, Handles: 20000, Over: true, Rejects: 30, Degraded: true},
	}
	stat, ok := underlayLineStat(stats)
	if !ok || stat.Client != "karing" {
		t.Fatalf("stat = %+v, want the degraded underlay to win the slot", stat)
	}
}

func TestUnderlayInspectorValue_ShowsCountersAndVerdict(t *testing.T) {
	at := time.Unix(1_000_000, 0)
	stat := events.UnderlayResourceStat{
		Client: "karing", PID: 35304, Threads: 2665, Handles: 31063,
		ThreadsPerHour: 126, Since: at.Add(-41 * time.Hour), Over: true,
	}
	got := underlayInspectorValue(stat, at)
	for _, want := range []string{"2665 thr", "31063 hdl", "pid 35304", "leaking", "+126 thr/h"} {
		if !strings.Contains(got, want) {
			t.Errorf("inspector value %q misses %q", got, want)
		}
	}
}

// The snapshot lands on the model and reaches the per-client lookup the
// inspector uses.
func TestUnderlayResourceCheckedUpdatesModel(t *testing.T) {
	m := &model{}
	m.applyEvent(events.Event{
		Kind: events.UnderlayResourceChecked,
		At:   time.Unix(1_000_000, 0),
		UnderlayResources: []events.UnderlayResourceStat{{
			Client: "karing", PID: 35304, Threads: 2665, Handles: 31063, Over: true,
		}},
	})
	stat, ok := m.underlayStatFor("karing")
	if !ok || stat.Threads != 2665 {
		t.Fatalf("stat = %+v ok=%v, want the published snapshot", stat, ok)
	}
	if _, ok := m.underlayStatFor("nope"); ok {
		t.Error("unknown client must not resolve to a stat")
	}
}

func flapAlert() events.ConfigFinding {
	return events.ConfigFinding{
		Level:      cfgLevelWarn,
		Field:      "runtime.underlay.karing.listener_flap",
		Client:     "karing",
		Message:    "karing proxy port 3067 dropped out and recovered 14 times in the last 6h (longest gap 12s, last 3m ago) — traffic through karing blinks on every gap even though the listener returns on its own",
		Suggestion: "restart karing to reset its core; if the flaps continue, its node/upstream is the suspect — the local listener recovers by itself each time",
	}
}

func proxyStalledAlert() events.ConfigFinding {
	return events.ConfigFinding{
		Level:      cfgLevelWarn,
		Field:      "runtime.client.karing.proxy_down",
		Client:     "karing",
		Message:    "Karing proxy port 3067 still listens but stopped accepting connections (no accept within 1.5s)",
		Suggestion: "check Karing core health (node/upstream); restart Karing to reset its core if apps stay broken",
	}
}

// The flap finding is matched by Field, before the keyword ladder — its copy
// contains "listener"/"traffic" but nothing that should reach a TUN or DNS
// branch.
func TestRuntimeAttentionAlias_ListenerFlapNamesRestart(t *testing.T) {
	got := runtimeAttentionAlias(flapAlert(), "karing", false)
	if got != "karing: restart it — its listener keeps dropping out" {
		t.Fatalf("alias = %q", got)
	}
	if !runtimeAlertIsUnderlayIssue(flapAlert()) {
		t.Error("flap finding should rank as an underlay issue")
	}
}

// A port that still listens but stopped accepting must NOT get the
// "enable the proxy port" chip: the switch the user would go looking for is
// already on, and the real suspect is the core's upstream.
func TestRuntimeAttentionAlias_StalledProxyIsNotAnUnavailablePort(t *testing.T) {
	got := runtimeAttentionAlias(proxyStalledAlert(), "karing", false)
	if got == "karing: proxy port unavailable" {
		t.Fatalf("alias = %q, want the stalled-core CTA, not the unavailable-port one", got)
	}
	if got != "karing: check its node/upstream — core stopped accepting" {
		t.Fatalf("alias = %q", got)
	}
}

// The plain "nothing is listening" form keeps its original chip.
func TestRuntimeAttentionAlias_UnavailableProxyPortKeepsEnableCTA(t *testing.T) {
	alert := events.ConfigFinding{
		Level:      cfgLevelWarn,
		Field:      "runtime.client.karing.proxy_down",
		Client:     "karing",
		Message:    "Karing proxy port 3067 is unavailable",
		Suggestion: "Karing proxy port 3067 is not reachable; enable Karing proxy/system-proxy/rule-based port and keep TUN off",
	}
	if got := runtimeAttentionAlias(alert, "karing", false); got != "karing: proxy port unavailable" {
		t.Fatalf("alias = %q", got)
	}
}

// The flap counter must show up on the dashboard BEFORE it becomes a finding —
// a healthy-but-flapping underlay is exactly the state the pilot was blind to.
func TestUnderlayHealthLine_FlappingListenerIsReportedBelowAlertThreshold(t *testing.T) {
	stat := events.UnderlayResourceStat{
		Client: "karing", PID: 50584, Threads: 109, Handles: 1251,
		Flaps: underlayFlapFloor, FlapsSince: time.Now().Add(-4 * time.Hour),
	}
	if _, ok := underlayLineStat([]events.UnderlayResourceStat{stat}); !ok {
		t.Fatal("a flapping underlay produced no dashboard line")
	}
	body := underlayHealthLineBody(stat, time.Now())
	if !strings.Contains(body, "listener flaps/6h") {
		t.Errorf("line = %q, want the flap count", body)
	}
	if strings.Contains(body, "climbing") {
		t.Errorf("line = %q, must not call a flat process climbing", body)
	}
	if v := underlayInspectorValue(stat, time.Now()); !strings.Contains(v, "flapping") || !strings.Contains(v, "flaps/6h") {
		t.Errorf("inspector = %q, want the flapping verdict and count", v)
	}
}

// One or two flaps a day stay quiet: that is the long-standing baseline.
func TestUnderlayHealthLine_SingleFlapStaysQuiet(t *testing.T) {
	stat := events.UnderlayResourceStat{Client: "karing", PID: 1, Threads: 109, Handles: 1251, Flaps: 1}
	if _, ok := underlayLineStat([]events.UnderlayResourceStat{stat}); ok {
		t.Error("a single flap should not claim the dashboard slot")
	}
}
