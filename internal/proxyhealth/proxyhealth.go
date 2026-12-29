// Package proxyhealth is an alert-only watcher over run_by=user proxy
// underlays (Karing, v2rayN, Hiddify, Throne, Happ). It periodically samples
// the OS process that owns each proxy client's local port and raises a
// RuntimeAlert when its handle or thread count crosses a "this underlay is
// leaking" threshold.
//
// Motivation (2026-07-20): Karing's core (karingService) leaks OS threads and
// handles (~840 threads/h, ~9200 handles/h measured), committing ~1GB/h of
// thread-stack memory and feeding the host commit-exhaustion that OOM-kills the
// watchdog. A healthy sing-box core holds ~34 threads / ~700 handles, flat.
// Nothing in vpn-pilot signalled this: the liveness / adapter / DNS / egress /
// proxy-port-down watchers all read green while the underlay bloats, because
// "port 3067 still listens" says nothing about the listener's resource use.
//
// Correlation (2026-07-26): a bloated core is a *risk*; a bloated core that
// also rejects upstream connections is an *outage the user is already feeling*
// (sing-box logs `socks5: request rejected, code=1`, every default-routed app
// blinks). The sing-box log filter feeds those rejections here via NoteReject,
// so the two independent signals — resource ceiling crossed, upstream refusing
// — produce ONE escalated finding instead of two unrelated chips. Two
// independent signals is also what .claude/rules/guards-recovery.md requires
// before a finding may claim more than "something looks off".
//
// The watcher also publishes a per-sweep snapshot (SnapshotFn) with the raw
// counters and their growth rate, so the TUI can show the underlay's condition
// continuously instead of only at threshold-crossing time.
//
// Alert-only by design (B16): this package NEVER stops, restarts, or mutates
// the proxy client. The offending process is user-owned; the alert tells the
// user to restart it. Any auto-action would be a separate opt-in knob after a
// period of observation.
//
// Windows-only sampling (native GetProcessHandleCount + Toolhelp32 thread
// count via nativeSample); on other platforms the sampler reports unavailable
// and Watch degrades to a no-op.
package proxyhealth

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
)

// ClientsForConfig projects proxy-type clients that expose a local port into
// the watch list. Mirrors tunnelhealth.TunnelsForConfig / nrptguard.RulesForConfig:
// a thin config->guard bridge so run.go does not hand-roll the filter. Sorted
// by name for stable iteration. Tunnel clients and portless entries are dropped
// (nothing to sample by port).
func ClientsForConfig(cfg *config.Config) []Client {
	if cfg == nil {
		return nil
	}
	out := make([]Client, 0, len(cfg.Clients))
	for name, spec := range cfg.Clients {
		if !strings.EqualFold(strings.TrimSpace(spec.Type), config.TypeProxy) || spec.Port <= 0 {
			continue
		}
		out = append(out, Client{Name: name, Port: spec.Port})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// LogFn mirrors the minimal logging seam used by the other guard packages.
type LogFn func(level, msg string)

const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

const logPrefix = "underlay-proxy-watch"

// watchInterval is how often each underlay is sampled. Resource counts move on
// a human timescale (a leak accretes over minutes-to-hours), so a slow poll is
// plenty and keeps the per-tick syscall cost negligible.
const watchInterval = 60 * time.Second

// alertCooldown rate-limits repeat alerts for the same client so a persistently
// bloated underlay produces one WARN every cooldown, not one per tick. An
// escalation (WARN -> ERROR) bypasses it: the user must learn about a live
// outage now, not up to ten minutes later.
const alertCooldown = 10 * time.Minute

// rejectWindow / rejectBurst mirror the B73 burst detector in
// internal/process/log_filters.go (socks5UpstreamRejectWindow / Threshold) so
// both surfaces agree on what "the underlay is refusing connections" means.
// Keep the two in sync; they describe the same observation from two angles.
const (
	rejectWindow = 5 * time.Minute
	rejectBurst  = 10
)

// flapWindow / flapBurst define "this underlay's listener is unstable".
//
// One drop->recover cycle is deliberately not a finding: the attach activator's
// recovery window absorbed it, the socket came back on its own, and native GUIs
// legitimately restart their listener when the user changes a mode. The rate is
// what separates that from a sick underlay — measured on this box, Karing sat at
// 1-3 flaps/day through 2026-07-23 and then rose to 27/day by 07-28, while every
// individual gap still self-healed in 2-10s. Six inside six hours is well above
// the quiet baseline and still needs two of them to be more than a coincidence.
//
// The window is long on purpose: a threshold shorter than the phenomenon it
// measures reports "fine" between bursts (the lesson from the resource counter
// that only spoke in levels, see .claude/rules/guards-recovery.md).
const (
	flapWindow = 6 * time.Hour
	flapBurst  = 6
)

// minRateSpan is the shortest observation span that yields a growth rate. Under
// it the extrapolation is noise (a 30-second window would report thousands of
// threads per hour off two samples).
const minRateSpan = 5 * time.Minute

// Client is one proxy underlay to watch: a display name and the local TCP port
// whose listener process is the underlay core.
type Client struct {
	Name string
	Port int
}

// Sample is a point-in-time resource reading for a process.
type Sample struct {
	PID     uint32
	Handles uint32
	Threads uint32
}

// Thresholds are the "this underlay is leaking" ceilings. A healthy proxy core
// sits far below these (sing-box ~34 threads / ~700 handles); Karing in its
// leaking state measured 2937 threads / 31386 handles, so these thresholds
// separate the two without false-positiving a busy-but-healthy core.
type Thresholds struct {
	Handles uint32
	Threads uint32
}

// DefaultThresholds — see Thresholds. Deliberately generous over a healthy
// baseline: only a genuine leak reaches four-figure threads / five-figure
// handles.
var DefaultThresholds = Thresholds{Handles: 12000, Threads: 1500}

// Sampler reads a process's resource counts. ok=false means the process is
// gone or unreadable (exited, protected, permission) — Watch skips it silently.
type Sampler func(pid uint32) (Sample, bool)

// PortResolver maps a local TCP port to its listener PID. ok=false means no
// listener right now (the client is down — the proxy-port-down watcher owns
// that condition, this one stays quiet).
type PortResolver func(port int) (uint32, bool)

// AlertFn publishes an alert-only finding. Production wires it to the bus; the
// nil AlertFn is tolerated (Guard falls back to a log line only).
type AlertFn func(events.ConfigFinding)

// SnapshotFn publishes the per-sweep resource snapshot for every watched
// underlay (healthy ones included) so the TUI can render a continuous line
// rather than only threshold-crossing alerts. nil disables publishing.
type SnapshotFn func([]events.UnderlayResourceStat)

// track is the per-client state that turns point samples into a diagnosis:
// where the current process generation started (so growth is a slope, not a
// level) and the recent upstream rejections attributed to this client.
type track struct {
	pid          uint32
	firstAt      time.Time
	firstThreads uint32
	firstHandles uint32
	lastSample   Sample
	lastAt       time.Time
	rejects      []time.Time
	flaps        []flap
}

// flap is one listener drop->recover cycle: when it started and how long the
// port was unreachable. Down is carried because "14 flaps, longest 12s" and
// "14 flaps, longest 2s" are different stories for the same count.
type flap struct {
	at   time.Time
	down time.Duration
}

// Guard owns the watch loop and its seams. Production binds sampler to the
// native syscall reader and resolver to portconflict.Lookup; tests substitute
// both plus nowFn to drive the cooldown deterministically.
type Guard struct {
	log      LogFn
	sampler  Sampler
	resolver PortResolver
	alert    AlertFn
	snapshot SnapshotFn
	thr      Thresholds
	nowFn    func() time.Time

	// mu guards tracks: NoteReject runs on the sing-box log-pipe goroutine
	// while the watch loop sweeps, so the two meet here.
	mu     sync.Mutex
	tracks map[string]*track

	lastAlertAt map[string]time.Time       // keyed by client name
	activeLevel map[string]events.Severity // level of the finding currently outstanding

	// The flap finding keeps its own cooldown/active state: it is a separate
	// Field with a separate lifecycle, and folding it into the maps above would
	// make a resource clear silently drop an outstanding flap alert.
	flapAlertAt map[string]time.Time
	flapActive  map[string]bool
}

// New builds a production Guard: native sampler + portconflict resolver.
// Pass nil log/alert/snapshot to disable that sink. On non-Windows builds the
// native sampler always reports unavailable, so Watch becomes a no-op.
func New(log LogFn, alert AlertFn, snapshot SnapshotFn) *Guard {
	if log == nil {
		log = func(string, string) {}
	}
	return &Guard{
		log:         log,
		sampler:     nativeSample,
		resolver:    nativeResolvePort,
		alert:       alert,
		snapshot:    snapshot,
		thr:         DefaultThresholds,
		nowFn:       time.Now,
		tracks:      map[string]*track{},
		lastAlertAt: map[string]time.Time{},
		activeLevel: map[string]events.Severity{},
		flapAlertAt: map[string]time.Time{},
		flapActive:  map[string]bool{},
	}
}

// NoteReject records one upstream socks5 rejection attributed to client. It is
// called from the sing-box log pipeline (internal/process) on every
// `socks5: request rejected, code=N` line, and is the second, independent
// signal behind the escalated "underlay degraded" finding. Safe for concurrent
// use; unknown clients are tracked lazily so a rejection that arrives before
// the first sweep is not lost.
func (g *Guard) NoteReject(client string, at time.Time) {
	client = strings.TrimSpace(client)
	if g == nil || client == "" {
		return
	}
	if at.IsZero() {
		at = g.now()
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	tr := g.trackLocked(client)
	tr.rejects = pruneRejects(append(tr.rejects, at), at)
}

// NoteListenerFlap records one proxy-listener drop->recover cycle for client.
// Called from the attach activator's watch loop (activator.ListenerFlapReporter)
// every time the port came back inside the recovery window, so the flap never
// reached the user as an outage. Safe for concurrent use.
//
// The activator deliberately does not alert on these: it sees one event and
// cannot know whether it is the third today or the thirtieth. This Guard holds
// the window, so it is the only place that can say "unstable".
func (g *Guard) NoteListenerFlap(client string, at time.Time, down time.Duration) {
	client = strings.TrimSpace(client)
	if g == nil || client == "" {
		return
	}
	if at.IsZero() {
		at = g.now()
	}
	if down < 0 {
		down = 0
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	tr := g.trackLocked(client)
	tr.flaps = pruneFlaps(append(tr.flaps, flap{at: at, down: down}), g.now())
}

// Watch samples every client on a fixed cadence until ctx is cancelled. An
// immediate first pass runs before the ticker so a already-bloated underlay is
// flagged at startup rather than one interval later. No-op when clients is
// empty (no proxy underlays configured).
func (g *Guard) Watch(ctx context.Context, clients []Client) {
	clients = filterWatchable(clients)
	if len(clients) == 0 {
		return
	}
	g.sweep(clients)
	ticker := time.NewTicker(watchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.sweep(clients)
		}
	}
}

// filterWatchable drops clients with no usable port and de-duplicates by port
// (two config entries pointing at the same underlay core are one process).
func filterWatchable(clients []Client) []Client {
	seen := map[int]bool{}
	out := make([]Client, 0, len(clients))
	for _, c := range clients {
		if c.Port <= 0 || seen[c.Port] {
			continue
		}
		seen[c.Port] = true
		out = append(out, c)
	}
	return out
}

func (g *Guard) sweep(clients []Client) {
	stats := make([]events.UnderlayResourceStat, 0, len(clients))
	for _, c := range clients {
		if stat, ok := g.check(c); ok {
			stats = append(stats, stat)
		}
		// Flaps are evaluated even when the process could not be sampled: a
		// flapping listener is a statement about the port, not about the
		// counters, and the two must not share a failure mode.
		g.evaluateFlaps(c, g.now())
	}
	if g.snapshot != nil {
		g.snapshot(stats)
	}
}

// check samples one underlay, updates its track, and alerts / clears based on
// the combined resource + rejection picture. Missing listener (client down) and
// unreadable process yield no stat: this watcher only speaks about a process it
// actually read.
func (g *Guard) check(c Client) (events.UnderlayResourceStat, bool) {
	now := g.now()
	pid, ok := g.resolver(c.Port)
	if !ok || pid == 0 {
		// Listener gone: the proxy-port-down watcher owns that condition, but
		// our leak finding must not outlive the process it described.
		g.dropTrack(c.Name)
		g.clearIfActive(c, "", now)
		return events.UnderlayResourceStat{}, false
	}
	s, ok := g.sampler(pid)
	if !ok {
		return events.UnderlayResourceStat{}, false
	}
	stat, restarted := g.record(c, s, now)
	if restarted {
		// A fresh process generation cannot be the leaking one we warned about,
		// and its listener has no history yet.
		g.clearIfActive(c, fmt.Sprintf("%s restarted (PID %d); resource counters reset", c.Name, s.PID), now)
		g.dropFlaps(c.Name)
		g.clearFlapIfActive(c, fmt.Sprintf("%s restarted (PID %d); listener flap history reset", c.Name, s.PID), now)
	}
	g.evaluate(c, stat, now)
	return stat, true
}

// record folds one sample into the client's track and projects the result into
// the plain-data stat. restarted reports whether this sample belongs to a new
// process generation (PID change), which resets the growth baseline.
func (g *Guard) record(c Client, s Sample, now time.Time) (events.UnderlayResourceStat, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	tr := g.trackLocked(c.Name)
	restarted := false
	if tr.firstAt.IsZero() || tr.pid != s.PID {
		restarted = !tr.firstAt.IsZero() && tr.pid != s.PID
		tr.pid = s.PID
		tr.firstAt = now
		tr.firstThreads = s.Threads
		tr.firstHandles = s.Handles
	}
	tr.lastSample = s
	tr.lastAt = now
	tr.rejects = pruneRejects(tr.rejects, now)
	tr.flaps = pruneFlaps(tr.flaps, now)

	stat := events.UnderlayResourceStat{
		Client:  c.Name,
		PID:     int(s.PID),
		Threads: int(s.Threads),
		Handles: int(s.Handles),
		Since:   tr.firstAt,
		Rejects: len(tr.rejects),
	}
	if len(tr.rejects) > 0 {
		stat.RejectsSince = tr.rejects[0]
	}
	stat.Flaps = len(tr.flaps)
	if len(tr.flaps) > 0 {
		stat.FlapsSince = tr.flaps[0].at
	}
	if span := now.Sub(tr.firstAt); span >= minRateSpan {
		hours := span.Hours()
		stat.ThreadsPerHour = float64(int64(s.Threads)-int64(tr.firstThreads)) / hours
		stat.HandlesPerHour = float64(int64(s.Handles)-int64(tr.firstHandles)) / hours
	}
	stat.Over = g.overThreshold(s)
	stat.Degraded = stat.Over && stat.Rejects >= rejectBurst
	return stat, restarted
}

func (g *Guard) overThreshold(s Sample) bool {
	return (g.thr.Threads > 0 && s.Threads >= g.thr.Threads) ||
		(g.thr.Handles > 0 && s.Handles >= g.thr.Handles)
}

// evaluate maps a stat onto the finding lifecycle: raise / escalate while the
// underlay is over its ceiling, clear once it is back under.
func (g *Guard) evaluate(c Client, stat events.UnderlayResourceStat, now time.Time) {
	if !stat.Over {
		g.clearIfActive(c, "", now)
		return
	}
	level := events.SevWarn
	if stat.Degraded {
		level = events.SevError
	}
	if !g.shouldEmit(c.Name, level, now) {
		return
	}
	g.emit(c, stat, level, now)
}

// shouldEmit applies the cooldown, with one exception: a level change (WARN ->
// ERROR when rejections start, ERROR -> WARN when they stop) is emitted
// immediately, because the finding's meaning — and its call to action —
// changed.
func (g *Guard) shouldEmit(client string, level events.Severity, now time.Time) bool {
	if g.activeLevel == nil {
		g.activeLevel = map[string]events.Severity{}
	}
	if g.lastAlertAt == nil {
		g.lastAlertAt = map[string]time.Time{}
	}
	active, seen := g.activeLevel[client]
	if !seen || active != level {
		return true
	}
	last, ok := g.lastAlertAt[client]
	return !ok || now.Sub(last) >= alertCooldown
}

func (g *Guard) emit(c Client, stat events.UnderlayResourceStat, level events.Severity, now time.Time) {
	g.lastAlertAt[c.Name] = now
	g.activeLevel[c.Name] = level

	// INFO slot (facts): what is bloated, how fast it grows, and whether the
	// underlay is already refusing traffic. CTA slot (Suggestion): the one
	// action the user can take. Split per the ui-attention convention.
	msg := leakMessage(c.Name, stat, g.thr, now)
	suggestion := leakSuggestion(c.Name, stat)

	logLevel := LevelWarn
	if level >= events.SevError {
		logLevel = LevelError
	}
	g.log(logLevel, fmt.Sprintf("%s: %s", logPrefix, msg))
	if g.alert == nil {
		return
	}
	g.alert(events.ConfigFinding{
		Level:      level,
		Field:      LeakField(c.Name),
		Client:     c.Name,
		Message:    msg,
		Suggestion: suggestion,
	})
}

// clearIfActive emits the Level=0 upsert-clear for a client that no longer has
// a leak finding (back under the ceiling, listener gone, or process restarted).
// note overrides the default clear wording. No-op when nothing is outstanding,
// so a healthy underlay never touches the bus.
func (g *Guard) clearIfActive(c Client, note string, now time.Time) {
	if g.activeLevel == nil {
		return
	}
	if _, active := g.activeLevel[c.Name]; !active {
		return
	}
	delete(g.activeLevel, c.Name)
	delete(g.lastAlertAt, c.Name)
	msg := note
	if strings.TrimSpace(msg) == "" {
		msg = fmt.Sprintf("%s underlay core is back within resource limits", c.Name)
	}
	g.log(LevelInfo, fmt.Sprintf("%s: %s", logPrefix, msg))
	if g.alert == nil {
		return
	}
	g.alert(events.ConfigFinding{
		Level:      events.SevInfo,
		Field:      LeakField(c.Name),
		Client:     c.Name,
		Message:    msg,
		Suggestion: fmt.Sprintf("no action needed for %s", c.Name),
	})
}

// evaluateFlaps raises / clears the listener-instability finding from the flap
// window. Separate lifecycle from the resource finding on purpose: an underlay
// can flap without leaking (measured 2026-07-30: Karing at 109 threads / 1251
// handles — nowhere near the leak ceiling — while its listener dropped out 27
// times a day).
func (g *Guard) evaluateFlaps(c Client, now time.Time) {
	g.mu.Lock()
	var flaps []flap
	if tr := g.tracks[c.Name]; tr != nil {
		tr.flaps = pruneFlaps(tr.flaps, now)
		flaps = append([]flap(nil), tr.flaps...)
	}
	g.mu.Unlock()

	if len(flaps) < flapBurst {
		g.clearFlapIfActive(c, "", now)
		return
	}
	if !g.shouldEmitFlap(c.Name, now) {
		return
	}
	g.emitFlap(c, flaps, now)
}

// shouldEmitFlap applies the same cooldown as the resource finding. There is no
// escalation path here (one level only), so a repeat is always rate-limited.
func (g *Guard) shouldEmitFlap(client string, now time.Time) bool {
	if g.flapActive == nil {
		g.flapActive = map[string]bool{}
	}
	if g.flapAlertAt == nil {
		g.flapAlertAt = map[string]time.Time{}
	}
	if !g.flapActive[client] {
		return true
	}
	last, ok := g.flapAlertAt[client]
	return !ok || now.Sub(last) >= alertCooldown
}

func (g *Guard) emitFlap(c Client, flaps []flap, now time.Time) {
	g.flapActive[c.Name] = true
	g.flapAlertAt[c.Name] = now

	msg := flapMessage(c, flaps, now)
	suggestion := flapSuggestion(c.Name)
	g.log(LevelWarn, fmt.Sprintf("%s: %s", logPrefix, msg))
	if g.alert == nil {
		return
	}
	g.alert(events.ConfigFinding{
		Level:      events.SevWarn,
		Field:      FlapField(c.Name),
		Client:     c.Name,
		Message:    msg,
		Suggestion: suggestion,
	})
}

// clearFlapIfActive emits the upsert-clear once the window drains back under the
// threshold (or the process was replaced). Written immediately rather than left
// to age out: a finding that outlives its cause devalues the whole queue.
func (g *Guard) clearFlapIfActive(c Client, note string, now time.Time) {
	if g.flapActive == nil || !g.flapActive[c.Name] {
		return
	}
	delete(g.flapActive, c.Name)
	delete(g.flapAlertAt, c.Name)
	msg := note
	if strings.TrimSpace(msg) == "" {
		msg = fmt.Sprintf("%s proxy listener has been stable for the last %s", c.Name, shortDuration(flapWindow))
	}
	g.log(LevelInfo, fmt.Sprintf("%s: %s", logPrefix, msg))
	if g.alert == nil {
		return
	}
	g.alert(events.ConfigFinding{
		Level:      events.SevInfo,
		Field:      FlapField(c.Name),
		Client:     c.Name,
		Message:    msg,
		Suggestion: fmt.Sprintf("no action needed for %s", c.Name),
	})
}

// FlapField is the RuntimeAlert Field for one underlay's listener-instability
// finding. Exported for the same reason as LeakField: the UI picks its CTA by
// Field, not by keyword.
func FlapField(client string) string {
	return "runtime.underlay." + client + ".listener_flap"
}

func flapMessage(c Client, flaps []flap, now time.Time) string {
	longest := time.Duration(0)
	for _, f := range flaps {
		if f.down > longest {
			longest = f.down
		}
	}
	last := flaps[len(flaps)-1]
	ago := ""
	if !last.at.IsZero() && now.After(last.at) {
		ago = fmt.Sprintf(", last %s ago", shortDuration(now.Sub(last.at)))
	}
	return fmt.Sprintf("%s proxy port %d dropped out and recovered %d times in the last %s (longest gap %s%s) — traffic through %s blinks on every gap even though the listener returns on its own",
		c.Name, c.Port, len(flaps), shortDuration(flapWindow), shortDuration(longest), ago, c.Name)
}

func flapSuggestion(client string) string {
	return fmt.Sprintf("restart %s to reset its core; if the flaps continue, its node/upstream is the suspect — the local listener recovers by itself each time", client)
}

// LeakField is the RuntimeAlert Field for one underlay's resource finding. It
// is exported because the UI matches on it to pick a concrete call-to-action
// (generic keyword matching used to read "tunnel" in the text and suggest
// turning TUN off, which is unrelated to a leaking core).
func LeakField(client string) string {
	return "runtime.underlay." + client + ".resource_leak"
}

func leakMessage(client string, stat events.UnderlayResourceStat, thr Thresholds, now time.Time) string {
	base := fmt.Sprintf("%s proxy process (PID %d) is at %d threads / %d handles — %s, likely a resource leak (healthy underlay is well under 100 threads / 1000 handles)",
		client, stat.PID, stat.Threads, stat.Handles, leadingMetric(stat, thr))
	if trend := trendClause(stat, now); trend != "" {
		base += "; " + trend
	}
	if stat.Degraded {
		base += fmt.Sprintf("; it also rejected %d upstream connections in the last %s — traffic routed through %s is failing now",
			stat.Rejects, shortDuration(rejectWindow), client)
	}
	return base
}

func leakSuggestion(client string, stat events.UnderlayResourceStat) string {
	if stat.Degraded {
		return fmt.Sprintf("restart %s now: its core is leaking and already refusing upstream connections, so sing-box has no working egress through it", client)
	}
	return fmt.Sprintf("restart %s to reset the leak; sustained growth commits host memory (~1MB per thread) and can OOM-kill the watchdog", client)
}

// trendClause renders the growth rate and how long it has been observed. Empty
// until the observation span reaches minRateSpan, and for a flat/shrinking
// process (a spike that is not growing is not a leak story).
func trendClause(stat events.UnderlayResourceStat, now time.Time) string {
	if stat.ThreadsPerHour <= 0 && stat.HandlesPerHour <= 0 {
		return ""
	}
	span := ""
	if !stat.Since.IsZero() && now.After(stat.Since) {
		span = " observed over " + shortDuration(now.Sub(stat.Since))
	}
	return fmt.Sprintf("growing +%.0f threads/h, +%.0f handles/h%s", stat.ThreadsPerHour, stat.HandlesPerHour, span)
}

// leadingMetric names whichever ceiling was crossed (or both) for the message.
func leadingMetric(stat events.UnderlayResourceStat, thr Thresholds) string {
	overThreads := thr.Threads > 0 && stat.Threads >= int(thr.Threads)
	overHandles := thr.Handles > 0 && stat.Handles >= int(thr.Handles)
	switch {
	case overThreads && overHandles:
		return "both over threshold"
	case overThreads:
		return "thread count over threshold"
	default:
		return "handle count over threshold"
	}
}

// shortDuration renders a span the way an operator reads it: "41h", "12m",
// "5m". time.Duration.String() would print "41h13m9.2s".
func shortDuration(d time.Duration) string {
	switch {
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
}

func (g *Guard) now() time.Time {
	if g.nowFn == nil {
		return time.Now()
	}
	return g.nowFn()
}

// trackLocked returns (creating if needed) the track for client. Caller holds mu.
func (g *Guard) trackLocked(client string) *track {
	if g.tracks == nil {
		g.tracks = map[string]*track{}
	}
	tr := g.tracks[client]
	if tr == nil {
		tr = &track{}
		g.tracks[client] = tr
	}
	return tr
}

// dropTrack forgets a client's process generation (listener gone). Rejections
// are kept: they describe traffic, not the process, and age out on their own.
func (g *Guard) dropTrack(client string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	tr := g.tracks[client]
	if tr == nil {
		return
	}
	tr.pid = 0
	tr.firstAt = time.Time{}
	tr.firstThreads = 0
	tr.firstHandles = 0
	tr.lastSample = Sample{}
	tr.lastAt = time.Time{}
}

func pruneRejects(in []time.Time, now time.Time) []time.Time {
	cut := now.Add(-rejectWindow)
	// Appended in time order, so only the expired head has to be looked at: under
	// a burst this runs for every line over a window of tens of thousands.
	i := 0
	for i < len(in) && !in[i].After(cut) {
		i++
	}
	return in[i:]
}

// dropFlaps forgets a client's flap history (the process was replaced, so the
// history belongs to a generation that no longer exists).
func (g *Guard) dropFlaps(client string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if tr := g.tracks[client]; tr != nil {
		tr.flaps = nil
	}
}

func pruneFlaps(in []flap, now time.Time) []flap {
	cut := now.Add(-flapWindow)
	out := in[:0]
	for _, f := range in {
		if f.at.After(cut) {
			out = append(out, f)
		}
	}
	return out
}
