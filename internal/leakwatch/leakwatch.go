// Package leakwatch is an alert-only watcher over the one egress path the
// pilot structurally cannot capture: loopback.
//
// sing-box's TUN intercepts everything the OS routes, but 127.0.0.1 is never
// routed — the stack short-circuits it inside the machine, so no interface and
// no route is involved. A process that dials an underlay's local proxy port
// (Karing's mixed port, say) therefore leaves through that underlay's exit with
// routing.rules never consulted, and the pilot sees nothing but the underlay's
// own outbound connections. Windows Firewall cannot close the hole either:
// loopback traffic is exempt from its filters, so "block chrome.exe to
// 127.0.0.1:3067" is not expressible. Observation is the control this package
// is built on; the one lever beyond it is ending a connection that already
// exists, which leakwatch.enforce turns on (see evict).
//
// Seen in practice: a browser, several desktop applications and one svchost
// were all talking to the underlay port directly while the pilot believed it
// owned the machine's egress. Those applications had cached the address from a
// period when the underlay published it as the system proxy;
// turning that setting off does not evict a client that already holds it.
//
// Three invariants, each with its own finding lifecycle:
//
//	doors — a process that is not the pilot holds connections to an underlay
//	        proxy port. That traffic bypasses routing.rules entirely.
//	seats — a port the pilot publishes as its own inbound is not held by
//	        sing-box. Either it is free (the next cached client leaks again) or
//	        another process took it, which reopens the door that was closed by
//	        reclaiming the port.
//	proxy — the WinINET system proxy points at a port that is not the pilot's,
//	        which re-teaches every application the bypass on their next read.
//
// Alert-only by design (B16): nothing here kills, restarts or reconfigures a
// user-owned process. The finding names the process, the port and the action.
package leakwatch

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/i18n"
	"singbox-watchdog/internal/notify"
	"singbox-watchdog/internal/proxyguard"
	"singbox-watchdog/internal/winnet"
	"singbox-watchdog/internal/winproc"
)

// LogFn receives one human-readable line per state change. Mirrors
// proxyhealth.LogFn so run.go wires both the same way.
type LogFn func(level, msg string)

const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

const logPrefix = "loopback-leak-watch"

// watchInterval is deliberately shorter than proxyhealth's minute: a leak is a
// live traffic path, not a slow resource trend, and the user wants to hear
// about it while the offending tab is still open.
const watchInterval = 20 * time.Second

// alertCooldown keeps a persistent leak from re-emitting every sweep. A level
// change bypasses it (see shouldEmit).
const alertCooldown = 10 * time.Minute

// escalateAfter is how many consecutive sweeps a leaking process must survive
// before the finding turns from WARN into ERROR. One sweep can catch a socket
// that a client is already abandoning (the address was cached, the connection
// is being torn down); surviving a minute means the application is actively
// using the bypass.
const escalateAfter = 3

// evictCooldown bounds how often the same intruder is closed. Sweeps run every
// 20s; closing at that rate would be a race with the application's reconnect
// loop rather than a correction, and the log would read as one.
const evictCooldown = 2 * time.Minute

// evictAttemptCap stops enforcement once a bypass has returned this many times.
// A client that comes back is not holding a stale socket — it is configured to
// use that port (Telegram, for one, keeps its own proxy setting, independent of
// Windows), and closing will never change that. Past the cap the pilot says so
// once and goes back to reporting, which is the honest outcome: the fix is in
// the application, not here.
const evictAttemptCap = 3

// notifyCooldown bounds desktop notifications per finding. The log and the TUI
// carry every change; the toast exists only to catch the user's eye once while
// they are looking elsewhere, and a notifier that repeats is a notifier people
// learn to dismiss without reading.
const notifyCooldown = 30 * time.Minute

// AlertFn publishes one finding. Nil disables alerting (tests, headless).
type AlertFn func(events.ConfigFinding)

// Door is a local port belonging to a proxy underlay. Anything that connects
// there leaves the machine through that underlay, past routing.rules.
type Door struct {
	Port int
	// Client is the configured client name that owns the port ("karing").
	Client string
	// Dialled marks the port the pilot itself uses as its upstream. Traffic
	// from sing-box to a dialled door is the normal path, not a leak; the
	// distinction only shapes the wording of the finding.
	Dialled bool
}

// Seat is a local port the pilot publishes as its own inbound — including a
// port reclaimed from an underlay so that clients which cached the old address
// land in the pilot's routing instead of bypassing it.
type Seat struct {
	Port int
	Tag  string
	// Type is the sing-box inbound type ("mixed", "http", "socks"). It decides
	// which seat may be published as the system proxy: a system proxy is read
	// by clients speaking either HTTP or SOCKS, so a mixed inbound is the only
	// one that cannot surprise a caller.
	Type string
}

// Intruder is one process found using a door.
type Intruder struct {
	Door    Door
	PID     uint32
	Process string
	Conns   int
	// Sockets carries the connections behind Conns, in the order the table
	// reported them. Enforcement closes exactly what was observed in this
	// sweep rather than re-reading the table: between a second read and the
	// close, the four-tuple can belong to a different socket.
	Sockets []Socket
	// Known marks a process listed in leakwatch.known_bypass: a deliberate
	// bypass, reported but never alarmed on. Kept in the snapshot so the
	// bypass stays visible rather than becoming invisible.
	Known bool
	// Note carries the configured reason for a Known bypass.
	Note string
}

// Socket is one connection's endpoint pair. It is what the OS matches on when
// a connection is closed, so it is carried whole rather than as a port number.
type Socket struct {
	Local  netip.AddrPort
	Remote netip.AddrPort
}

// SeatState is one seat's ownership as observed, not as configured.
type SeatState struct {
	Seat    Seat
	Held    bool   // someone listens on the port
	Ours    bool   // ...and it is the pilot's sing-box
	PID     uint32 // holder, when Held
	Process string // holder's process name, best-effort
}

// SysProxyState is the WinINET system proxy as it would be read by an
// application starting right now.
type SysProxyState struct {
	Enabled bool
	Server  string
	// AtPilot is true when the configured proxy address is one of the pilot's
	// own seats — then the setting is harmless, it funnels clients inward.
	AtPilot bool
	// Known is false when the proxy could not be read at all; callers must not
	// turn an unreadable setting into a finding.
	Known bool
}

// Report is one full observation. It is pure data so both the watch loop and
// doctor can render it without sharing lifecycle state.
type Report struct {
	Intruders []Intruder
	Seats     []SeatState
	SysProxy  SysProxyState
	// Sampled is false when the TCP or process table was unreadable. An empty Report
	// then means "we do not know", never "nothing is leaking".
	Sampled bool
	// PilotRunning reports whether a sing-box process exists at all. An empty
	// seat only means "the door is unguarded" once the pilot is supposed to be
	// holding it: at pre-flight, and during the seconds after a restart,
	// sing-box has not bound anything yet and every seat is legitimately free.
	// Without this the check would fire on every single startup.
	PilotRunning bool
}

// DoorsForConfig projects proxy-type clients into the door list: the port the
// pilot dials plus every declared sibling port. Sorted by port for stable
// iteration and stable finding text.
func DoorsForConfig(cfg *config.Config) []Door {
	return doorsForProfile(cfg, "")
}

func doorsForProfile(cfg *config.Config, profile string) []Door {
	if cfg == nil {
		return nil
	}
	active := make(map[string]bool, len(cfg.Profiles[profile]))
	for _, name := range cfg.Profiles[profile] {
		active[name] = true
	}
	// Inactive clients can still have a listener of their own. Keep their
	// ports in scope, but use the active client to attribute a shared port.
	var current, other []string
	for name := range cfg.Clients {
		if active[name] {
			current = append(current, name)
		} else {
			other = append(other, name)
		}
	}
	sort.Strings(current)
	sort.Strings(other)

	out := make([]Door, 0, len(cfg.Clients))
	seen := map[int]bool{}
	add := func(name string, port int, dialled bool) {
		if port > 0 && port <= 65535 && !seen[port] {
			seen[port] = true
			out = append(out, Door{Port: port, Client: name, Dialled: dialled})
		}
	}
	for _, names := range [][]string{current, other} {
		for _, name := range names {
			if spec := cfg.Clients[name]; spec.Type == config.TypeProxy {
				add(name, spec.Port, true)
			}
		}
		for _, name := range names {
			if spec := cfg.Clients[name]; spec.Type == config.TypeProxy {
				for _, port := range spec.SiblingPorts {
					add(name, port, false)
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// SeatsForConfig projects the pilot's own loopback inbounds (the generator's
// extra_inbounds overrides) into the seat list. These are the ports whose
// ownership by sing-box is the whole point of reclaiming them.
func SeatsForConfig(cfg *config.Config) []Seat {
	if cfg == nil {
		return nil
	}
	out := make([]Seat, 0, len(cfg.SingBox.Overrides.ExtraInbounds))
	seen := map[int]bool{}
	for _, in := range cfg.SingBox.Overrides.ExtraInbounds {
		port := intFromAny(in["listen_port"])
		if port <= 0 || seen[port] {
			continue
		}
		seen[port] = true
		tag, _ := in["tag"].(string)
		typ, _ := in["type"].(string)
		out = append(out, Seat{Port: port, Tag: tag, Type: strings.ToLower(strings.TrimSpace(typ))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// PilotProxyAddress returns the loopback address to publish as the system
// proxy so that clients reading it land inside pilot routing, or "" when the
// config exposes no inbound fit for the job.
//
// Only a `mixed` inbound qualifies. The Windows system proxy is consumed by
// clients that speak HTTP and by clients that speak SOCKS, and nothing in the
// setting distinguishes them; publishing an http-only inbound would quietly
// break every SOCKS consumer. Lowest port wins for a stable, predictable
// choice when several qualify.
func PilotProxyAddress(cfg *config.Config) string {
	for _, s := range SeatsForConfig(cfg) { // already sorted by port
		if s.Type == "mixed" {
			return "127.0.0.1:" + strconv.Itoa(s.Port)
		}
	}
	return ""
}

// intFromAny reads a YAML-decoded number, which arrives as int, int64, float64
// or (from JSON-ish payloads) a string.
func intFromAny(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case string:
		p, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil {
			return 0
		}
		return p
	}
	return 0
}

// track is the per-finding history behind escalation: a leak that survives
// sweeps is a different story from one caught mid-teardown.
type track struct {
	firstAt time.Time
	sweeps  int
	lastAt  time.Time
	port    int
	process string
	client  string
	known   bool
	seat    Seat
}

// WatchConfig is the scope and policy derived from one applied snapshot.
type WatchConfig struct {
	Doors []Door
	Seats []Seat
	watchPolicy
}

type watchPolicy struct {
	// The expected seat-holder process name is independent of the child PID.
	singboxName string
	// Allowed bypasses indexed by normalized process name.
	known                map[string]string
	enforce              bool
	desktopNotifications bool
}

// WatchConfigFor derives loopback monitoring from the active profile and config.
func WatchConfigFor(cfg *config.Config, profile string) WatchConfig {
	return WatchConfig{Doors: doorsForProfile(cfg, profile), Seats: SeatsForConfig(cfg), watchPolicy: watchPolicyFor(cfg)}
}

func watchPolicyFor(cfg *config.Config) watchPolicy {
	policy := watchPolicy{singboxName: singBoxProcessName(cfg), known: knownBypassMap(cfg), desktopNotifications: true}
	if cfg != nil {
		policy.enforce = cfg.LeakWatch.EnforceEnabled()
		policy.desktopNotifications = cfg.LeakWatch.DesktopNotificationsEnabled()
	}
	return policy
}

// Guard owns the watch loop and its seams. Production binds the live TCP
// table, process snapshot and WinINET reader; tests substitute all three plus
// nowFn to drive escalation and cooldown deterministically.
type Guard struct {
	log      LogFn
	alert    AlertFn
	nowFn    func() time.Time
	tcpTable func(winnet.TCPTableClass) ([]winnet.TCPRow, error)
	procs    func() ([]winproc.ProcessInfo, error)
	sysProxy func() (discover.WinINETProxy, bool)
	watchPolicy
	// selfPID is excluded from door traffic: the watchdog's own probes and the
	// egress bridge legitimately dial the underlay.
	selfPID uint32
	// closeConn ends one connection. A seam so tests can drive the eviction
	// policy without an elevated process or a real socket.
	closeConn func(local, remote netip.AddrPort) error

	// notify raises a desktop notification for severe findings. The finding is
	// "traffic is leaving outside the VPN right now", which the user needs
	// while looking at a browser, not at the pilot's log.
	notify notify.Notifier

	mu           sync.Mutex
	tracks       map[string]*track
	activeLevel  map[string]events.Severity
	lastAlertAt  map[string]time.Time
	lastNotifyAt map[string]time.Time
	evictions    map[string]*eviction
	// clientOf remembers the Client a finding was raised with, so its clear
	// carries the same one. The UI keys alerts by Field+Client: a clear that
	// names the Field but not the Client matches nothing there, and the
	// finding outlives its cause (2026-09-27: an evict finding sat in Actions
	// needed for 14 hours after the socket was gone and the clear was sent).
	clientOf map[string]string
}

// eviction is the per-intruder enforcement history. It exists to answer one
// question on every sweep: is closing this again still a correction, or has it
// become a fight the pilot cannot win?
type eviction struct {
	attempts int
	lastAt   time.Time
	closed   int
	// gaveUp latches once the attempt cap is reached, so the finding that
	// replaces enforcement is said once instead of every sweep.
	gaveUp bool
	// blocked latches the "system proxy still publishes the door" refusal for
	// the same reason.
	blocked bool
}

// New builds a production Guard. Pass nil log/alert to disable that sink.
func New(cfg *config.Config, log LogFn, alert AlertFn) *Guard {
	if log == nil {
		log = func(string, string) {}
	}
	policy := watchPolicyFor(cfg)
	return &Guard{
		log:          log,
		alert:        alert,
		nowFn:        time.Now,
		tcpTable:     winnet.TCPTable,
		procs:        winproc.Snapshot,
		sysProxy:     func() (discover.WinINETProxy, bool) { return discover.SystemProxy().WinINETUser, true },
		watchPolicy:  policy,
		selfPID:      uint32(os.Getpid()),
		closeConn:    winnet.CloseTCPConnection,
		notify:       desktopNotifier(policy.desktopNotifications),
		tracks:       map[string]*track{},
		activeLevel:  map[string]events.Severity{},
		lastAlertAt:  map[string]time.Time{},
		lastNotifyAt: map[string]time.Time{},
		evictions:    map[string]*eviction{},
		clientOf:     map[string]string{},
	}
}

// Reconfigure applies the next scope between watch loops. State for findings
// still in scope is kept, including escalation, cooldowns and eviction budget.
// A config change can retire a finding even without a readable TCP snapshot.
func (g *Guard) Reconfigure(next WatchConfig) {
	g.mu.Lock()
	defer g.mu.Unlock()

	doors := make(map[int]string, len(next.Doors))
	for _, d := range next.Doors {
		doors[d.Port] = d.Client
	}
	seats := make(map[int]Seat, len(next.Seats))
	for _, s := range next.Seats {
		seats[s.Port] = s
	}
	for field, t := range g.tracks {
		if t.seat.Port != 0 {
			if seats[t.seat.Port] != t.seat || !sameProcess(g.singboxName, next.singboxName) {
				g.clearIfActive(field, "", "the configured inbound changed; its previous ownership warning was cleared")
			}
			continue
		}
		client, watched := doors[t.port]
		_, known := next.known[strings.ToLower(trimExe(t.process))]
		evictField := evictFieldPrefix + strings.TrimPrefix(field, intruderFieldPrefix)
		if !watched || client != t.client || known != t.known || sameProcess(t.process, next.singboxName) {
			note := "the configuration changed how this underlay connection is monitored"
			g.clearIfActive(field, "", note)
			g.clearIfActive(evictField, "", note)
			delete(g.tracks, field)
			delete(g.evictions, field)
		} else if g.enforce && !next.enforce {
			g.clearIfActive(evictField, "", "loopback eviction is disabled in the new configuration")
			delete(g.evictions, field)
		}
	}
	if len(next.Doors) == 0 && len(next.Seats) == 0 {
		g.clearIfActive(SysProxyField, "", "there are no configured loopback ports to monitor")
	}
	g.watchPolicy = next.watchPolicy
	g.notify = desktopNotifier(next.desktopNotifications)
}

// singBoxProcessName derives the expected seat holder from singbox.path,
// defaulting to the shipped binary name when the path is empty.
func singBoxProcessName(cfg *config.Config) string {
	path := ""
	if cfg != nil {
		path = cfg.SingBox.Path
	}
	path = strings.TrimSpace(path)
	if path == "" {
		return "sing-box.exe"
	}
	path = strings.ReplaceAll(path, "\\", "/")
	if i := strings.LastIndex(path, "/"); i >= 0 {
		path = path[i+1:]
	}
	if path == "" {
		return "sing-box.exe"
	}
	return path
}

// Watch samples until ctx is done. No-op when there is nothing to watch.
func (g *Guard) Watch(ctx context.Context, doors []Door, seats []Seat) {
	if g == nil || ctx.Err() != nil || (len(doors) == 0 && len(seats) == 0) {
		return
	}
	t := time.NewTicker(watchInterval)
	defer t.Stop()
	g.sweep(doors, seats)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			g.sweep(doors, seats)
		}
	}
}

// Inspect takes one observation without touching finding state. doctor calls
// it directly; the watch loop calls it and then runs the lifecycle over the
// result.
func (g *Guard) Inspect(doors []Door, seats []Seat) Report {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inspect(doors, seats)
}

func (g *Guard) inspect(doors []Door, seats []Seat) Report {
	var rep Report
	rows, err := g.tcpTable(winnet.TCPTableAll)
	if err != nil || len(rows) == 0 {
		rep.SysProxy = g.readSysProxy(seats)
		return rep
	}
	names, pilotPIDs, pilotRunning := g.processNames(rows)
	if names == nil {
		// Without process identities even the pilot's upstream looks
		// like an intruder. Keep the previous findings until the next sweep.
		rep.SysProxy = g.readSysProxy(seats)
		return rep
	}
	rep.Sampled = true
	rep.PilotRunning = pilotRunning

	// Who listens where. The holder of a door is the underlay itself; its own
	// connections to that port (a core talking to its own listener) are not a
	// leak, so holders are excluded alongside the pilot.
	listeners := map[int]uint32{}
	for _, r := range rows {
		if r.State == winnet.TCPStateListen {
			port := int(r.LocalAddr.Port())
			if _, dup := listeners[port]; !dup {
				listeners[port] = r.OwningPID
			}
		}
	}

	rep.Seats = g.seatStates(seats, listeners, names)

	// The pilot's PIDs: every sing-box process plus this watchdog. Membership
	// comes from the process snapshot, not only from seat ownership — during a
	// restart sing-box is already dialling its upstream before it has bound a
	// single inbound, and counting those dials as a leak would accuse the pilot
	// of bypassing itself (observed 2026-09-15).
	pilot := map[uint32]bool{g.selfPID: true}
	for pid := range pilotPIDs {
		pilot[pid] = true
	}
	for _, st := range rep.Seats {
		if st.Ours {
			pilot[st.PID] = true
		}
	}

	doorByPort := make(map[int]Door, len(doors))
	for _, d := range doors {
		doorByPort[d.Port] = d
	}

	type key struct {
		port int
		pid  uint32
	}
	counts := map[key]int{}
	sockets := map[key][]Socket{}
	for _, r := range rows {
		if r.State != winnet.TCPStateEstab {
			continue
		}
		if !r.RemoteAddr.Addr().IsLoopback() {
			continue
		}
		port := int(r.RemoteAddr.Port())
		if _, isDoor := doorByPort[port]; !isDoor {
			continue
		}
		if pilot[r.OwningPID] || r.OwningPID == 0 {
			continue
		}
		if holder, ok := listeners[port]; ok && holder == r.OwningPID {
			continue
		}
		k := key{port: port, pid: r.OwningPID}
		counts[k]++
		sockets[k] = append(sockets[k], Socket{Local: r.LocalAddr, Remote: r.RemoteAddr})
	}

	rep.Intruders = make([]Intruder, 0, len(counts))
	for k, n := range counts {
		in := Intruder{
			Door:    doorByPort[k.port],
			PID:     k.pid,
			Process: names[k.pid],
			Conns:   n,
			Sockets: sockets[k],
		}
		if note, ok := g.knownBypass(in.Process); ok {
			in.Known, in.Note = true, note
		}
		rep.Intruders = append(rep.Intruders, in)
	}
	sort.Slice(rep.Intruders, func(i, j int) bool {
		a, b := rep.Intruders[i], rep.Intruders[j]
		if a.Conns != b.Conns {
			return a.Conns > b.Conns
		}
		if a.Process != b.Process {
			return a.Process < b.Process
		}
		return a.PID < b.PID
	})

	rep.SysProxy = g.readSysProxy(seats)
	return rep
}

func (g *Guard) seatStates(seats []Seat, listeners map[int]uint32, names map[uint32]string) []SeatState {
	out := make([]SeatState, 0, len(seats))
	for _, s := range seats {
		st := SeatState{Seat: s}
		if pid, ok := listeners[s.Port]; ok {
			st.Held = true
			st.PID = pid
			st.Process = names[pid]
			st.Ours = sameProcess(st.Process, g.singboxName)
		}
		out = append(out, st)
	}
	return out
}

// processNames resolves the PIDs present in rows — one snapshot per sweep,
// never one lookup per row — and, from the same snapshot, which PIDs are
// sing-box and whether sing-box is running at all.
func (g *Guard) processNames(rows []winnet.TCPRow) (names map[uint32]string, pilot map[uint32]bool, running bool) {
	names, pilot = map[uint32]string{}, map[uint32]bool{}
	if g.procs == nil {
		return nil, nil, false
	}
	want := make(map[uint32]bool, len(rows))
	for _, r := range rows {
		if r.OwningPID > 0 {
			want[r.OwningPID] = true
		}
	}
	snap, err := g.procs()
	if err != nil {
		return nil, nil, false
	}
	for _, p := range snap {
		if want[p.PID] {
			names[p.PID] = p.Name
		}
		if sameProcess(p.Name, g.singboxName) {
			pilot[p.PID] = true
			running = true
		}
	}
	return names, pilot, running
}

func desktopNotifier(enabled bool) notify.Notifier {
	if !enabled {
		return notify.Nop
	}
	return notify.Desktop()
}

// knownBypassMap indexes leakwatch.known_bypass by normalised process name.
func knownBypassMap(cfg *config.Config) map[string]string {
	if cfg == nil || len(cfg.LeakWatch.KnownBypass) == 0 {
		return nil
	}
	out := make(map[string]string, len(cfg.LeakWatch.KnownBypass))
	for _, kb := range cfg.LeakWatch.KnownBypass {
		name := strings.ToLower(trimExe(kb.Process))
		if name == "" {
			continue
		}
		out[name] = strings.TrimSpace(kb.Note)
	}
	return out
}

// knownBypass reports whether process is an allowed bypass, and why.
func (g *Guard) knownBypass(process string) (string, bool) {
	if len(g.known) == 0 {
		return "", false
	}
	note, ok := g.known[strings.ToLower(trimExe(process))]
	return note, ok
}

// sameProcess compares two process names the way Windows reports them from
// different sources: the TCP-table snapshot yields "sing-box", the configured
// path yields "sing-box.exe", and a case difference is never meaningful here.
// Comparing them raw produced the finding "3067 is held by sing-box, not by
// sing-box.exe" (2026-09-15) — the check accusing the pilot of not being
// itself.
func sameProcess(a, b string) bool {
	return strings.EqualFold(trimExe(a), trimExe(b))
}

func trimExe(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 4 && strings.EqualFold(s[len(s)-4:], ".exe") {
		return s[:len(s)-4]
	}
	return s
}

func (g *Guard) readSysProxy(seats []Seat) SysProxyState {
	if g.sysProxy == nil {
		return SysProxyState{}
	}
	p, ok := g.sysProxy()
	if !ok {
		return SysProxyState{}
	}
	st := SysProxyState{Known: true, Enabled: p.Enable, Server: strings.TrimSpace(p.Server)}
	if !st.Enabled || st.Server == "" {
		return st
	}
	for _, entry := range strings.FieldsFunc(st.Server, func(r rune) bool { return r == ';' || r == ',' }) {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		port := proxyPort(entry)
		matched := false
		for _, s := range seats {
			if s.Port == port && proxyguard.IsLoopbackProxy(entry) {
				matched = true
				break
			}
		}
		if !matched {
			st.AtPilot = false
			return st
		}
		st.AtPilot = true
	}
	return st
}

// proxyPort extracts the port from a WinINET proxy value. Handles the bare
// "host:port" form and the scheme-qualified "http=host:port;https=host:port"
// form, taking the first entry. readSysProxy checks each entry separately.
func proxyPort(server string) int {
	s := server
	if i := strings.IndexAny(s, ";,"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, "="); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "http://"), "https://")
	if i := strings.LastIndex(s, ":"); i >= 0 {
		return intFromAny(strings.TrimSpace(s[i+1:]))
	}
	return 0
}

// sweep runs one observation through the finding lifecycle.
func (g *Guard) sweep(doors []Door, seats []Seat) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rep := g.inspect(doors, seats)
	if !rep.Sampled {
		// An unreadable TCP table says nothing about leaks. Clearing findings
		// here would report "resolved" on the strength of missing data.
		return
	}
	now := g.nowFn()

	live := make(map[string]bool, len(rep.Intruders)+len(rep.Seats)+1)

	for _, in := range rep.Intruders {
		field := IntruderField(in.Door.Port, in.Process, in.PID)
		live[field] = true
		t := g.tracks[field]
		if t == nil {
			t = &track{firstAt: now, port: in.Door.Port, process: in.Process, client: in.Door.Client, known: in.Known}
			g.tracks[field] = t
			if in.Known {
				// Logged once, on arrival: a deliberate bypass should leave a
				// trace (so "traffic went around the pilot at 19:21" is still
				// answerable later) without raising a finding that competes
				// with the accidental leaks this watcher exists to catch.
				g.log(LevelInfo, fmt.Sprintf("%s: %s", logPrefix, knownBypassMessage(in)))
			}
		}
		t.sweeps++
		t.lastAt = now
		if in.Known {
			continue
		}
		level := events.SevWarn
		if t.sweeps >= escalateAfter {
			level = events.SevError
		}
		if g.shouldEmit(field, level, now) {
			g.emit(field, in.Door.Client, level, intruderMessage(in, t, now), intruderSuggestion(in))
		}
		g.evict(in, rep.SysProxy, field, now, live)
	}

	for _, st := range rep.Seats {
		field := SeatField(st.Seat.Port)
		if st.Ours {
			g.clearIfActive(field, "", fmt.Sprintf("pilot holds port %d again", st.Seat.Port))
			continue
		}
		if !st.Held && !rep.PilotRunning {
			// sing-box is not running: an unbound inbound is the expected
			// state, not an open door. Saying otherwise would make every
			// start-up and every restart emit a false finding.
			g.clearIfActive(field, "", fmt.Sprintf("port %d is unbound because sing-box is not running", st.Seat.Port))
			continue
		}
		live[field] = true
		t := g.tracks[field]
		if t == nil {
			t = &track{firstAt: now, seat: st.Seat}
			g.tracks[field] = t
		}
		t.sweeps++
		t.lastAt = now
		// A seat held by a stranger is worse than a free seat: the door is not
		// merely unguarded, something else is answering on it.
		level := events.SevWarn
		if st.Held {
			level = events.SevError
		}
		if g.shouldEmit(field, level, now) {
			g.emit(field, "", level, seatMessage(st, g.singboxName), seatSuggestion(st))
		}
	}

	if f := sysProxyFinding(rep.SysProxy); f != nil {
		live[SysProxyField] = true
		if g.shouldEmit(SysProxyField, f.Level, now) {
			g.emit(SysProxyField, "", f.Level, f.Message, f.Suggestion)
		}
	} else {
		g.clearIfActive(SysProxyField, "", "system proxy no longer points past the pilot")
	}

	for field := range g.activeLevel {
		if !live[field] {
			g.clearIfActive(field, "", clearWording(field))
		}
	}
	for field := range g.tracks {
		if !live[field] {
			delete(g.tracks, field)
			// The attempt count belongs to this process on this door. Once it
			// is gone, a later return is a new situation and deserves the full
			// budget again rather than inheriting a cap it never earned.
			delete(g.evictions, field)
		}
	}
}

// evict closes the connections one intruder holds, under the conditions that
// keep closing a correction instead of a reflex:
//
//   - opt-in (leakwatch.enforce), because this reaches into a process the pilot
//     does not own;
//   - an independent second signal — the WinINET system proxy must not still
//     publish a port outside the pilot, or the client re-dials the moment its
//     socket dies and the only visible result is churn;
//   - rate limited to one round per evictCooldown;
//   - capped at evictAttemptCap rounds, after which the bypass is reported as
//     a configured one instead of being fought.
//
// Known bypasses never reach here: sweep skips them before the call.
func (g *Guard) evict(in Intruder, sp SysProxyState, field string, now time.Time, live map[string]bool) {
	if !g.enforce || g.closeConn == nil || len(in.Sockets) == 0 {
		return
	}
	ev := g.evictions[field]
	if ev == nil {
		ev = &eviction{}
		g.evictions[field] = ev
	}
	evField := EvictionField(in.Door.Port, in.Process, in.PID)

	// An unreadable system proxy counts as "points outside", not as "fine".
	// The check exists to avoid churn — closing a socket the client re-opens a
	// moment later — and the cause of that churn is exactly the setting we
	// failed to read. Treating unknown as permission to act would fight an
	// application over a condition we cannot see, which is the same mistake as
	// clearing a finding on a failed sample.
	if !sp.Known || (sp.Enabled && !sp.AtPilot) {
		if !ev.blocked {
			ev.blocked = true
			reason := "the system proxy still points outside the pilot"
			if !sp.Known {
				reason = "the system proxy setting could not be read"
			}
			g.log(LevelWarn, fmt.Sprintf("%s: not evicting %s — %s, "+
				"so the client would reconnect immediately; fix that setting first", logPrefix, intruderName(in), reason))
		}
		return
	}
	ev.blocked = false
	if ev.gaveUp {
		// The finding that replaced enforcement stays live while the bypass
		// does: dropping it out of live here would clear it on the next sweep
		// and re-raise it on the one after, which reads as flapping rather
		// than as a standing decision.
		live[evField] = true
		return
	}
	if !ev.lastAt.IsZero() && now.Sub(ev.lastAt) < evictCooldown {
		return
	}
	if ev.attempts >= evictAttemptCap {
		ev.gaveUp = true
		live[evField] = true
		if g.shouldEmit(evField, events.SevError, now) {
			g.emit(evField, in.Door.Client, events.SevError,
				fmt.Sprintf("%s returned to 127.0.0.1:%d after %d evictions — the application is configured to use that "+
					"port, not merely holding a socket it cached; enforcement stopped for it",
					intruderName(in), in.Door.Port, ev.attempts),
				"change the proxy setting inside that application, or add it to leakwatch.known_bypass if the bypass is intended")
		}
		return
	}

	ev.attempts++
	ev.lastAt = now
	closed := 0
	var firstErr error
	for _, s := range in.Sockets {
		if err := g.closeConn(s.Local, s.Remote); err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		closed++
	}
	ev.closed += closed

	if errors.Is(firstErr, winnet.ErrCloseNeedsElevation) {
		// Not a per-process problem and not one more sweeps will solve: the
		// pilot itself cannot close anything in this state.
		ev.gaveUp = true
		live[evField] = true
		if g.shouldEmit(evField, events.SevError, now) {
			g.emit(evField, in.Door.Client, events.SevError,
				fmt.Sprintf("cannot evict %s: closing a connection needs an elevated pilot", intruderName(in)),
				"start the pilot via bin\\start.ps1 (self-elevating), or close the sockets once with scripts\\evict-loopback-leaks.ps1 -Apply")
		}
		return
	}
	if closed == 0 {
		if firstErr != nil {
			g.log(LevelWarn, fmt.Sprintf("%s: could not evict %s from 127.0.0.1:%d: %v",
				logPrefix, intruderName(in), in.Door.Port, firstErr))
		}
		return
	}
	msg := fmt.Sprintf("%s: evicted %s from 127.0.0.1:%d — %s closed, the process keeps running and its next connection "+
		"goes through the pilot", logPrefix, intruderName(in), in.Door.Port, plural(closed, "connection", "connections"))
	if firstErr != nil {
		msg += fmt.Sprintf(" (%d could not be closed: %v)", len(in.Sockets)-closed, firstErr)
	}
	g.log(LevelWarn, msg)
}

// sysProxyFinding returns the finding for a system proxy that teaches clients
// to bypass the pilot, or nil when the setting is harmless.
func sysProxyFinding(st SysProxyState) *events.ConfigFinding {
	if !st.Known || !st.Enabled || st.Server == "" || st.AtPilot {
		return nil
	}
	return &events.ConfigFinding{
		Level: events.SevWarn,
		Field: SysProxyField,
		Message: fmt.Sprintf(i18n.Text("Системный прокси включён. В настройках %s есть адрес вне пилота.",
			"The system proxy is enabled. The settings %s include an address outside the pilot."), st.Server),
		Suggestion: i18n.Text("Отключите системный прокси или укажите локальный порт пилота для каждого протокола.",
			"Turn off the system proxy or use a local pilot inbound port for each protocol."),
	}
}

func (g *Guard) shouldEmit(field string, level events.Severity, now time.Time) bool {
	active, seen := g.activeLevel[field]
	if !seen || active != level {
		return true
	}
	last, ok := g.lastAlertAt[field]
	return !ok || now.Sub(last) >= alertCooldown
}

func (g *Guard) emit(field, client string, level events.Severity, msg, suggestion string) {
	g.activeLevel[field] = level
	g.lastAlertAt[field] = g.nowFn()
	g.clientOf[field] = client

	logLevel := LevelWarn
	if level >= events.SevError {
		logLevel = LevelError
	}
	g.log(logLevel, fmt.Sprintf("%s: %s", logPrefix, msg))
	g.maybeNotify(field, level, msg, suggestion)
	if g.alert == nil {
		return
	}
	g.alert(events.ConfigFinding{
		Level:      level,
		Field:      field,
		Client:     client,
		Message:    msg,
		Suggestion: suggestion,
	})
}

// maybeNotify raises a desktop notification for a severe finding, at most once
// per notifyCooldown per field. WARN never notifies: at that point the watcher
// has seen the bypass once and it may be a socket already being torn down —
// interrupting the user over that would teach them to ignore the channel.
func (g *Guard) maybeNotify(field string, level events.Severity, msg, suggestion string) {
	if g.notify == nil || level < events.SevError {
		return
	}
	now := g.nowFn()
	if last, ok := g.lastNotifyAt[field]; ok && now.Sub(last) < notifyCooldown {
		return
	}
	g.lastNotifyAt[field] = now

	body := msg
	if suggestion != "" {
		body = msg + " — " + suggestion
	}
	// Called synchronously: the Notifier owns its own asynchrony (the desktop
	// one spawns a helper and returns), which keeps this deterministic for
	// tests and keeps the sweep off the hook for a slow shell.
	g.notify("vpn-pilot: traffic is bypassing the pilot", body)
}

// clearIfActive emits the Level=0 upsert-clear for a finding that no longer
// holds. No-op when nothing is outstanding, so a clean machine never touches
// the bus.
func (g *Guard) clearIfActive(field, client, note string) {
	if _, active := g.activeLevel[field]; !active {
		return
	}
	// The clear must be addressed exactly like the raise was: the consumer
	// matches on Field+Client, and door findings are raised with the door's
	// client. Callers that do not know the client pass "" and get it from here.
	if client == "" {
		client = g.clientOf[field]
	}
	delete(g.clientOf, field)
	delete(g.activeLevel, field)
	delete(g.lastAlertAt, field)
	delete(g.tracks, field)
	// The eviction history dies with the finding it belongs to: a process that
	// comes back later starts from a clean budget rather than inheriting a cap
	// it never earned. This is the path that actually runs for a leak that
	// stops -- the prune loop below never sees the track, because it is
	// already gone from here.
	delete(g.evictions, field)
	if strings.TrimSpace(note) == "" {
		note = clearWording(field)
	}
	g.log(LevelInfo, fmt.Sprintf("%s: %s", logPrefix, note))
	if g.alert == nil {
		return
	}
	g.alert(events.ConfigFinding{
		Level:      events.SevInfo,
		Field:      field,
		Client:     client,
		Message:    note,
		Suggestion: "no action needed",
	})
}

func clearWording(field string) string {
	switch {
	case strings.HasPrefix(field, evictFieldPrefix):
		return "that process is off the underlay port, so there is nothing left to evict"
	case strings.HasPrefix(field, seatFieldPrefix):
		return "pilot holds its inbound port again"
	case field == SysProxyField:
		return "system proxy no longer points past the pilot"
	default:
		return "no process is bypassing the pilot through that port any more"
	}
}

const (
	intruderFieldPrefix = "runtime.leak.door."
	seatFieldPrefix     = "runtime.leak.seat."
	evictFieldPrefix    = "runtime.leak.evict."
	// SysProxyField keys the system-proxy finding.
	SysProxyField = "runtime.leak.sysproxy"
)

// EvictionField keys the finding that enforcement gave up on one process. It is
// separate from that process's door finding on purpose: "traffic is bypassing
// the pilot" and "the pilot tried to stop it and cannot" are different facts
// with different fixes, and folding them into one key would let the second
// overwrite the first.
func EvictionField(port int, process string, pid uint32) string {
	return evictFieldPrefix + strings.TrimPrefix(IntruderField(port, process, pid), intruderFieldPrefix)
}

// intruderName renders a process for a message: name and PID when the name is
// known, the PID alone when it is not.
func intruderName(in Intruder) string {
	if strings.TrimSpace(in.Process) == "" {
		return fmt.Sprintf("pid %d", in.PID)
	}
	return fmt.Sprintf("%s (pid %d)", in.Process, in.PID)
}

// IntruderField keys one process-on-a-door finding. The PID is part of the key
// so that a restarted application produces a fresh finding instead of silently
// inheriting the old one's cooldown.
func IntruderField(port int, process string, pid uint32) string {
	name := strings.TrimSpace(process)
	if name == "" {
		name = "pid" + strconv.FormatUint(uint64(pid), 10)
	}
	return fmt.Sprintf("%s%d.%s.%d", intruderFieldPrefix, port, strings.ToLower(name), pid)
}

// SeatField keys one seat-ownership finding.
func SeatField(port int) string {
	return fmt.Sprintf("%s%d", seatFieldPrefix, port)
}

func intruderMessage(in Intruder, t *track, now time.Time) string {
	proc := in.Process
	if strings.TrimSpace(proc) == "" {
		proc = fmt.Sprintf("pid %d", in.PID)
	} else {
		proc = fmt.Sprintf("%s (pid %d)", proc, in.PID)
	}
	where := fmt.Sprintf("127.0.0.1:%d", in.Door.Port)
	if in.Door.Client != "" {
		where += " (" + in.Door.Client + ")"
	}
	msg := fmt.Sprintf("%s holds %s to %s — that traffic leaves through the underlay's own exit, bypassing pilot routing",
		proc, plural(in.Conns, "connection", "connections"), where)
	if span := now.Sub(t.firstAt); t.sweeps >= escalateAfter && span > 0 {
		msg += fmt.Sprintf("; seen for %s", roundSpan(span))
	}
	return msg
}

func knownBypassMessage(in Intruder) string {
	proc := strings.TrimSpace(in.Process)
	if proc == "" {
		proc = fmt.Sprintf("pid %d", in.PID)
	}
	msg := fmt.Sprintf("declared bypass: %s is using 127.0.0.1:%d (%s) directly", proc, in.Door.Port, in.Door.Client)
	if in.Note != "" {
		msg += " — " + in.Note
	}
	return msg
}

func intruderSuggestion(in Intruder) string {
	proc := strings.TrimSpace(in.Process)
	if proc == "" {
		proc = fmt.Sprintf("the process holding pid %d", in.PID)
	}
	return fmt.Sprintf("restart %s so it re-reads its proxy settings, or clear the proxy address inside it "+
		"(applications keep a cached loopback proxy across a system-proxy change)", proc)
}

func seatMessage(st SeatState, want string) string {
	tag := st.Seat.Tag
	if tag == "" {
		tag = "inbound"
	}
	if !st.Held {
		return fmt.Sprintf("nothing listens on 127.0.0.1:%d, the port the pilot publishes as %s — "+
			"any application still holding that address will bypass pilot routing on its next request",
			st.Seat.Port, tag)
	}
	holder := st.Process
	if strings.TrimSpace(holder) == "" {
		holder = fmt.Sprintf("pid %d", st.PID)
	} else {
		holder = fmt.Sprintf("%s (pid %d)", holder, st.PID)
	}
	return fmt.Sprintf("127.0.0.1:%d is held by %s, not by %s — the pilot's %s is not the one answering there",
		st.Seat.Port, holder, want, tag)
}

func seatSuggestion(st SeatState) string {
	if !st.Held {
		return "check that sing-box started: a bind conflict on this port drops the pilot's inbound and reopens the bypass"
	}
	return fmt.Sprintf("stop whatever took port %d (an underlay moved back onto it?) and restart the pilot so sing-box can bind it",
		st.Seat.Port)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

func roundSpan(d time.Duration) time.Duration {
	switch {
	case d >= time.Hour:
		return d.Round(time.Minute)
	case d >= time.Minute:
		return d.Round(10 * time.Second)
	default:
		return d.Round(time.Second)
	}
}

// Findings renders a Report as findings without any lifecycle state. doctor
// uses it for its one-shot view; the watch loop does not (it needs escalation
// and cooldown, which are stateful).
func Findings(rep Report, singboxName string) []events.ConfigFinding {
	if !rep.Sampled {
		return nil
	}
	out := make([]events.ConfigFinding, 0, len(rep.Intruders)+len(rep.Seats)+1)
	for _, in := range rep.Intruders {
		if in.Known {
			continue // declared bypass; see leakwatch.known_bypass
		}
		out = append(out, events.ConfigFinding{
			Level:      events.SevWarn,
			Field:      IntruderField(in.Door.Port, in.Process, in.PID),
			Client:     in.Door.Client,
			Message:    intruderMessage(in, &track{firstAt: time.Time{}}, time.Time{}),
			Suggestion: intruderSuggestion(in),
		})
	}
	for _, st := range rep.Seats {
		if st.Ours {
			continue
		}
		if !st.Held && !rep.PilotRunning {
			// Pre-flight runs before sing-box starts, so every seat is free by
			// definition; reporting that would fire on every launch.
			continue
		}
		level := events.SevWarn
		if st.Held {
			level = events.SevError
		}
		out = append(out, events.ConfigFinding{
			Level:      level,
			Field:      SeatField(st.Seat.Port),
			Message:    seatMessage(st, singboxName),
			Suggestion: seatSuggestion(st),
		})
	}
	if f := sysProxyFinding(rep.SysProxy); f != nil {
		out = append(out, *f)
	}
	return out
}

// ExpectedSeatHolder is the process name a seat must be held by, derived from
// singbox.path. Exported so doctor can name it in a finding without a Guard.
func ExpectedSeatHolder(cfg *config.Config) string { return singBoxProcessName(cfg) }

// LiveReport takes one observation with the production seams. It is the entry
// point for callers that want a snapshot without owning a watch loop (doctor).
func LiveReport(cfg *config.Config, doors []Door, seats []Seat) (Report, bool) {
	g := New(cfg, nil, nil)
	rep := g.Inspect(doors, seats)
	return rep, rep.Sampled
}
