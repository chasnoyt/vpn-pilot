package events

import (
	"time"

	"singbox-watchdog/internal/config"
)

type Kind int

const (
	Starting Kind = iota
	Running
	Exited
	Restarting
	Frozen
	Shutdown
	// ProfileSwitched signals that the orchestrator finished applying a
	// CmdSwitchProfile: the Event's Profile field carries the new active profile
	// name, Client is empty. Consumers (the TUI) swap their client list from
	// the pre-built map keyed on this name.
	ProfileSwitched
	// ConfigChecked signals a refreshed doctor-findings snapshot for the TUI.
	// The Event's Findings field carries the payload; all other fields are
	// zero. Emitted by the orchestrator in response to CmdRunDoctor and after
	// a successful CmdSwitchProfile.
	ConfigChecked
	// ConfigError is a one-shot mirror of activator.StateConfigError on the
	// sing-box activator. Emitted by the orchestrator in auto config mode when
	// sbgen.Build / applyOverrides / sbgen.Write fails: sing-box does not
	// start, the activator state goes to StateConfigError, and this event
	// fires alongside so the event log + [d] doctor panel pick up the
	// generator's error text in Event.ConfigErrMsg. The state and event are
	// siblings — UI rendering reads state every frame; this event drives
	// only the event log + dossier surfaces.
	ConfigError
	// ProbeChecked carries the latest runtime routing/probe diagnostics. These
	// results are observation-only: a failing probe does not drive activator
	// StateDown/Frozen and never blocks sing-box startup.
	ProbeChecked
	// TraceURLChecked carries the result of a user-triggered Trace URL request.
	// It is observation-only: the trace explains policy and network reachability
	// for one URL, but never mutates activator state or restarts clients.
	TraceURLChecked
	// RuntimeAlert carries a user-actionable runtime symptom observed from the
	// running stack (for example a burst of sing-box DNS exchange failures).
	// It is observation-only: alerts drive TUI attention/call-to-action surfaces
	// but never mutate activator state or restart clients. RuntimeAlert is an
	// upsert/clear record keyed by ConfigFinding Field + Client: Level >= Warn
	// creates or updates an action, while Level < Warn clears the matching
	// active action.
	RuntimeAlert
	// ClientUnavailable means a run_by=user VPN client's routing surface
	// (adapter or local proxy port) is currently unavailable. Unlike Exited, it
	// does not imply that a process owned by the supervisor terminated.
	ClientUnavailable
	// EgressChecked carries the latest egress visibility snapshot (public IP,
	// country/ASN as seen from the watchdog process, plus IPv6 leak probe
	// result). Observation-only: a failing snapshot or a leak signal never
	// mutates activator state or restarts clients; it only feeds the TUI
	// Egress panel and may produce a RuntimeAlert for a confirmed IPv6 leak.
	EgressChecked
	// ProxyHandshakeChecked carries a periodic snapshot of recent inbound
	// protocol-handshake mismatches on pilot's own inbound ports — e.g. a SOCKS
	// client speaking SOCKS5 to the HTTP http-bridge :18080. The Event's
	// HandshakeMismatches field carries the per-peer tally (who, how many, since
	// when). Observation-only: it feeds the System proxy tab's "Proxy handshake
	// errors" panel and never mutates state or restarts clients.
	ProxyHandshakeChecked
	// EgressFailureChecked carries a periodic snapshot of recent OUTBOUND
	// failures observed in the sing-box log — destinations that could not be
	// reached because the underlay egress hop is down (e.g. a proxy client's
	// SOCKS port refused) or the dial timed out. The Event's EgressFailures
	// field carries the per-host tally (which host, why, via which client, how
	// many, since when). Observation-only: it feeds the "Recent egress failures"
	// panel and the Dashboard egress-health line, and never mutates state or
	// restarts clients.
	EgressFailureChecked
	// DirectEgressChecked carries a periodic direct-egress canary probe result:
	// whether an app that IGNORES the pilot proxy (bare fetch()/curl --noproxy —
	// system DNS resolve + plain TCP dial, no HTTP(S)_PROXY) can still reach the
	// internet from this host. On a proxy-only stack such apps have no egress at
	// all, which surfaces as confusing per-app DNS timeouts (the B114/pxpipe
	// symptom class); this event feeds the Dashboard "Direct egress" line that
	// names the machine property instead. Observation-only: never mutates state
	// or restarts clients.
	DirectEgressChecked
	// UnderlayResourceChecked carries a periodic resource snapshot of the proxy
	// underlay cores (Karing et al.): thread/handle counts, the growth rate
	// since the watch started, and how many upstream socks5 rejections the same
	// underlay produced recently. It exists because "the proxy port still
	// listens" says nothing about the listener's health — a leaking core keeps
	// the port open while it rots. Observation-only: it feeds the Dashboard
	// underlay line and never mutates state or restarts clients.
	UnderlayResourceChecked
	// ConfigApplied publishes a config snapshot the supervisor produced outside
	// the TUI — today first-start initialization, which discovers clients and
	// rewrites config.yaml on the main goroutine after the TUI already started
	// with its own copy. Event.Config carries the snapshot (B119: the TUI and
	// the orchestrator never share one mutable *config.Config, so a change made
	// on the supervisor side has to be handed over explicitly).
	ConfigApplied
	// TunnelDataChecked carries one type=tunnel client's data-plane verdict
	// (tunnel-health): whether traffic actually crosses the tunnel, not just
	// whether its adapter is Up. Event.TunnelData carries the payload. A state
	// event (StateKey "tunnel-data:<client>") — emitted on change, so it goes
	// through Bus.Publish and the latest value survives a dropped send.
	TunnelDataChecked
)

func (k Kind) String() string {
	switch k {
	case Starting:
		return "starting"
	case Running:
		return "running"
	case Exited:
		return "exited"
	case Restarting:
		return "restarting"
	case Frozen:
		return "frozen"
	case Shutdown:
		return "shutdown"
	case ProfileSwitched:
		return "profile-switched"
	case ConfigChecked:
		return "config-checked"
	case ConfigError:
		return "config-error"
	case ProbeChecked:
		return "probe-checked"
	case TraceURLChecked:
		return "trace-url-checked"
	case RuntimeAlert:
		return "runtime-alert"
	case ClientUnavailable:
		return "client-unavailable"
	case EgressChecked:
		return "egress-checked"
	case ProxyHandshakeChecked:
		return "proxy-handshake-checked"
	case EgressFailureChecked:
		return "egress-failure-checked"
	case DirectEgressChecked:
		return "direct-egress-checked"
	case UnderlayResourceChecked:
		return "underlay-resource-checked"
	case ConfigApplied:
		return "config-applied"
	case TunnelDataChecked:
		return "tunnel-data-checked"
	}
	return "unknown"
}

type Event struct {
	Kind    Kind
	PID     int
	At      time.Time
	Err     error
	Attempt int
	// Client is the client key (e.g. "ov-home"); empty for global/sing-box events.
	Client string
	// Profile carries the new active profile name for ProfileSwitched events;
	// empty for every other Kind.
	Profile string
	// Findings carries a doctor snapshot for ConfigChecked events; nil for
	// every other Kind. Kept as a plain-data slice so the events package
	// stays dependency-free (no import cycle with internal/doctor).
	Findings []ConfigFinding
	// ConfigErrMsg carries the generator error text for ConfigError events
	// (auto-config sbgen.Build / applyOverrides / sbgen.Write failure) and
	// the FATAL tail for fast-fail child exits. Empty for every other Kind.
	ConfigErrMsg string
	// ConfigErrCategory tags the *kind* of fast-fail when known (e.g.
	// "bind-conflict", "permission-denied", "missing-dep", "config-parse"),
	// or "" when the classifier could not match a signature. Drives UI
	// attention text/alias selection. Empty for every Kind other than
	// ConfigError. The values are taken verbatim from
	// activator.FastFailCategory and kept here as plain strings to avoid
	// a cycle (events ← activator).
	ConfigErrCategory string
	// ConfigErrDetail carries structured facts extracted from the FATAL tail
	// alongside ConfigErrCategory — for example {"port":"18080",
	// "host":"127.0.0.1"} on a bind-conflict, or {"resource":"./bin/x"}
	// on a missing-dep. Nil when the classifier matched no detail. Plain
	// map[string]string shape keeps this dependency-free.
	ConfigErrDetail map[string]string
	// ProbeFindings carries runtime route/probe diagnostics for ProbeChecked
	// events. It reuses ConfigFinding's plain shape so the UI can render
	// doctor and probe diagnostics without importing their implementation
	// packages.
	ProbeFindings []ConfigFinding
	// TraceURL carries a user-triggered URL trace result for TraceURLChecked.
	TraceURL TraceURLResult
	// RuntimeAlert carries one actionable runtime symptom for RuntimeAlert
	// events. It reuses ConfigFinding's plain shape so the UI can rank and
	// render it without importing runtime detector implementation packages.
	RuntimeAlert ConfigFinding
	// Egress carries the latest egress visibility snapshot for EgressChecked
	// events; zero value for every other Kind. Plain-data shape keeps the
	// events package free of dependencies on internal/egress.
	Egress EgressInfo
	// HandshakeMismatches carries the recent inbound protocol-mismatch tally for
	// ProxyHandshakeChecked events; nil for every other Kind.
	HandshakeMismatches []ProxyHandshakeStat
	// EgressFailures carries the recent outbound-failure tally (per destination
	// host) for EgressFailureChecked events; nil for every other Kind.
	EgressFailures []EgressFailureStat
	// DirectEgress carries the latest direct-egress canary probe result for
	// DirectEgressChecked events; zero value for every other Kind. Plain-data
	// shape keeps the events package free of dependencies on internal/egress.
	DirectEgress DirectEgressInfo
	// UnderlayResources carries the per-client proxy-underlay resource snapshot
	// for UnderlayResourceChecked events; nil for every other Kind.
	UnderlayResources []UnderlayResourceStat
	// TunnelData carries one tunnel client's data-plane verdict for
	// TunnelDataChecked events; zero value for every other Kind.
	TunnelData TunnelDataStat
	// Config carries a published config snapshot for ConfigApplied events; nil
	// for every other Kind. The receiver owns it outright (it is a config.Clone
	// made for this event) and may adopt it as its working copy (B119).
	Config *config.Config
	// ConfigPath is where Config lives on disk. Set when a ConfigApplied event
	// also moves the file the TUI edits — the startup menu can swap the whole
	// config file, and an editor that kept saving to the launch path would
	// write the user's changes into the config that is no longer running.
	// Empty means "same file as before".
	ConfigPath string
	// Seq is the StateBoard sequence number of a state event (see StateKey),
	// assigned by Bus.Publish; 0 for events that never went through the board.
	// Consumers use it to apply each transition once and never roll back.
	Seq uint64
}

// UnderlayResourceStat is one proxy underlay core's resource reading plus the
// two derived facts that turn a raw counter into a diagnosis: the growth rate
// since the watch started (a leak is a slope, not a level) and the recent
// upstream-rejection count for the same client (the symptom the user actually
// feels — traffic failing through that underlay). Degraded means both hold at
// once: the core is over its resource ceiling AND it is rejecting connections.
// Plain-data shape keeps the events package dependency-free.
type UnderlayResourceStat struct {
	Client         string    // configured client name, e.g. "karing"
	PID            int       // listener process owning the client's local port
	Threads        int       // current OS thread count
	Handles        int       // current OS handle count
	ThreadsPerHour float64   // growth rate since Since (0 until a second sample)
	HandlesPerHour float64   // growth rate since Since (0 until a second sample)
	Since          time.Time // first sample of the current process generation
	Over           bool      // at or above a leak threshold (handles or threads)
	Rejects        int       // upstream socks5 rejections counted in the recent window
	RejectsSince   time.Time // oldest rejection still inside that window
	Degraded       bool      // Over && Rejects over the burst threshold
	Flaps          int       // listener drop->recover cycles counted in the flap window
	FlapsSince     time.Time // oldest flap still inside that window
}

// Tunnel data-plane verdicts (TunnelDataStat.Verdict).
const (
	TunnelDataOK         = "ok"         // a reply came back through the tunnel
	TunnelDataSuspect    = "suspect"    // one signal silent, none answered
	TunnelDataDead       = "dead"       // two or more independent signals silent
	TunnelDataRecovering = "recovering" // the supervisor is reconnecting the client
	TunnelDataUnknown    = ""           // not probed (link down, no target, offline)
)

// TunnelDataStat is the data-plane view of one type=tunnel client: the layer
// above "adapter Up". Signals is a short human summary of what each probe
// saw ("gw 10.0.0.1 no ARP reply · dns 10.0.0.53 silent"); Recovery names the
// automatic-reconnect state ("" when none). Plain data, dependency-free.
type TunnelDataStat struct {
	Client   string
	Adapter  string
	Verdict  string    // one of the TunnelData* constants
	Signals  string    // per-signal summary of the last probe
	Recovery string    // e.g. "auto reconnect 1/3 at 21:33" | "auto reconnect paused (3/h)"
	Since    time.Time // when the current verdict started
	At       time.Time // last probe
}

// DirectEgressInfo is the wire-level projection of egress.DirectResult: the
// outcome of one direct-egress canary probe (system DNS resolve + plain TCP
// dial of Host, deliberately WITHOUT any proxy). Alive()==false means an app
// that ignores HTTP(S)_PROXY has no internet on this host right now. Cause is
// a stable class: dns-timeout | dns-error | tcp-timeout | tcp-refused |
// tcp-error ("" when alive).
type DirectEgressInfo struct {
	Host  string // canary "host:port" probed, e.g. "www.gstatic.com:443"
	DNSOK bool   // system-resolver lookup succeeded
	TCPOK bool   // plain TCP dial succeeded
	Cause string // failure class ("" when alive)
	Err   string // short underlying error ("" when alive)
	At    time.Time
}

// Alive reports whether both probe stages succeeded — i.e. unproxied apps can
// reach the internet from this host.
func (i DirectEgressInfo) Alive() bool { return i.DNSOK && i.TCPOK }

// IsZero reports whether i carries no probe result yet.
func (i DirectEgressInfo) IsZero() bool { return i.Host == "" && i.At.IsZero() }

// ProxyHandshakeStat is one aggregated inbound handshake-mismatch source: a
// remote peer that repeatedly spoke the wrong protocol to a pilot inbound. For
// example a SOCKS5 client hitting the HTTP http-bridge logs SOCKS5 bytes the
// http inbound cannot parse; this records who (Peer), what they spoke (Label),
// which inbound they hit (Tag/Proto), how many times (Count), and the window
// (First..Last). Plain-data shape keeps the events package dependency-free.
type ProxyHandshakeStat struct {
	Tag     string // inbound tag, e.g. "http-bridge"
	Proto   string // inbound protocol the client mismatched against, e.g. "http"
	Peer    string // remote peer host (the "who", IP only)
	Process string // best-effort owning process of the loopback connector ("" = unresolved)
	PID     int    // owning PID of the connector (0 = unresolved)
	Label   string // detected client protocol, e.g. "SOCKS5 client greeting"
	Count   int    // occurrences within the window
	First   time.Time
	Last    time.Time
}

// EgressFailureStat is one aggregated outbound failure: a destination host
// sing-box could not reach, grouped by host. The break is DOWNSTREAM of
// sing-box (routing worked; the egress hop or the destination did not), so this
// is the symptom an app like git/apt/a browser sees as "can't connect". Cause
// is a stable class ("underlay-down" / "timeout" / "refused" / "no-egress" /
// "other"); Via names the underlay client responsible when known (e.g. the
// proxy client whose SOCKS port refused). Plain-data shape keeps the events
// package dependency-free.
type EgressFailureStat struct {
	Host  string // destination host or host:port, e.g. "github.com" / "203.0.113.19:443"
	Cause string // stable class: underlay-down | timeout | refused | no-egress | other
	Via   string // responsible underlay client when known ("" = unattributed)
	// Scoped: Via carries only named routes (corp domains and the like), not
	// the default egress. A scoped underlay-down row is that client's own
	// state — it is not connected yet or is down — and the Dashboard egress
	// line does not read it as a dead internet egress.
	Scoped bool
	Count  int // occurrences within the window
	First  time.Time
	Last   time.Time
}

// EgressInfo is the wire-level projection of egress.Info. The TUI consumes it
// directly; mapping back to internal/egress.Info happens via egress.FromEvent.
type EgressInfo struct {
	IP          string
	IP6         string
	CountryCode string
	Region      string
	City        string
	Org         string
	ASN         string
	Hostname    string
	At          time.Time
	Err         string
}

type TraceStepStatus string

const (
	TraceStepPending TraceStepStatus = "pending"
	TraceStepOK      TraceStepStatus = "ok"
	TraceStepWarn    TraceStepStatus = "warn"
	TraceStepError   TraceStepStatus = "error"
	TraceStepSkipped TraceStepStatus = "skipped"
)

type TraceURLResult struct {
	URL      string
	Profile  string
	Target   string
	Client   string
	Outbound string
	At       time.Time
	Steps    []TraceURLStep

	// Diagnosis is a one-line root-cause verdict derived purely from Steps
	// (no extra probing): the single most likely reason the chain failed,
	// or a success note. DiagnosisCategory is the machine-readable class
	// (e.g. "RouteOwnerWrong", "ClientChannelDown", "OK"). Both empty when
	// no result has been computed yet.
	Diagnosis         string
	DiagnosisCategory string
}

type TraceURLStep struct {
	Name   string
	Status TraceStepStatus
	Detail string
	Error  string
}

// ConfigFinding is the plain-data projection of doctor.Finding that lives on
// the event bus. The TUI consumes it directly; mapping back to doctor.Finding
// happens inside cmd/watchdog.
type ConfigFinding struct {
	// Level is the finding Severity (SevInfo=0, SevWarn=1, SevError=2),
	// matching doctor.Level and the UI's cfgLevel scale. It is intentionally
	// NOT events.Level (log verbosity, which is offset by one because it
	// includes Debug) — the typed Severity makes the compiler reject that
	// mix-up. SevInfo (0) currently doubles as the "resolved / clear this
	// alert" signal in the UI (see Tier-2 backlog to make that explicit).
	Level      Severity
	Field      string
	Message    string
	Suggestion string
	Client     string
}

// FieldUplinkOffline is the RuntimeAlert Field of the "no internet uplink"
// finding (orchestrator, internal/uplink verdict). Shared so the TUI matches
// it Field-first instead of on copy keywords.
const FieldUplinkOffline = "runtime.uplink"

// Severity is the user-facing seriousness of a diagnostic finding. It is a
// distinct type from Level (log verbosity, which includes Debug and is thus
// offset by one) so the compiler rejects assigning a log Level into a finding
// Severity — the off-by-one class of bug (events.LvlInfo=1 vs SevInfo=0) that
// used to silently leak resolved alerts into the TUI.
type Severity int8

const (
	SevInfo  Severity = iota // 0 — advisory; also the resolved/clear signal
	SevWarn                  // 1 — actionable, non-fatal
	SevError                 // 2 — actionable, severe
)

func (s Severity) String() string {
	switch s {
	case SevInfo:
		return "INFO"
	case SevWarn:
		return "WARN"
	case SevError:
		return "ERROR"
	}
	return "?"
}

// Severity maps a log Level to a finding Severity (Debug/Info -> Info,
// Warn -> Warn, Error -> Error). It is the single audited bridge between the
// two scales — use it instead of an int() cast across them.
func (l Level) Severity() Severity {
	switch l {
	case LvlError:
		return SevError
	case LvlWarn:
		return SevWarn
	default:
		return SevInfo
	}
}

type Source int

const (
	SrcSupervisor Source = iota
	SrcSingBox
	SrcUI
	// SrcActivator classifies messages from activator logic that isn't tied to a
	// specific child process (e.g. CLI invocations, user-mode watcher state).
	SrcActivator
)

func (s Source) String() string {
	switch s {
	case SrcSupervisor:
		return "supervisor"
	case SrcSingBox:
		return "singbox"
	case SrcUI:
		return "ui"
	case SrcActivator:
		return "activator"
	}
	return "?"
}

type Level int

const (
	LvlDebug Level = iota
	LvlInfo
	LvlWarn
	LvlError
)

func (l Level) String() string {
	switch l {
	case LvlDebug:
		return "DEBUG"
	case LvlInfo:
		return "INFO"
	case LvlWarn:
		return "WARN"
	case LvlError:
		return "ERROR"
	}
	return "?"
}

type LogEntry struct {
	At     time.Time
	Level  Level
	Source Source
	Msg    string
	// Client is the client key this line belongs to; empty for global lines.
	Client string
}

type Bus struct {
	Events chan Event
	Logs   chan LogEntry
	// State is the authoritative latest-wins record of state events (B124);
	// see StateBoard. Emit through Publish so state events land on it. Nil
	// only for hand-built buses in tests, where Publish degrades to the plain
	// best-effort send.
	State *StateBoard
}

func NewBus() *Bus {
	return &Bus{
		Events: make(chan Event, 64),
		Logs:   make(chan LogEntry, 512),
		State:  NewStateBoard(),
	}
}

// Command is the user-intent type flowing UI → orchestrator via Commands.In.
// Concrete types implement commandTag(); this tagged-union shape lets some
// commands carry parameters (CmdSwitchProfile.Name, CmdRestartClient.Name)
// while keeping the parameterless variants as zero-value structs.
type Command interface{ commandTag() }

// CmdRestart asks to restart the currently-focused target. Before Stage 7 this
// always means sing-box; Stage 7 routes it via CmdRestartClient.
type CmdRestart struct{}

// CmdShutdown asks to terminate the whole orchestrator cleanly.
type CmdShutdown struct{}

// CmdSwitchProfile switches the active profile to Name. Reserved; Stage 7
// wires it in the orchestrator.
type CmdSwitchProfile struct{ Name string }

// CmdRestartClient restarts one specific client. Reserved; Stage 7 wires it.
type CmdRestartClient struct{ Name string }

// CmdReconnectClient asks the client's activator to drop its live session and
// connect again (tunnel-health data-plane recovery, owner-approved
// 2026-11-02). Unlike CmdRestartClient it is supervisor-initiated: it never
// lifts a hold or ends a frozen series, and activators that cannot act on
// their own (run_by=user) ignore it. Reason goes to the log.
type CmdReconnectClient struct{ Name, Reason string }

// CmdRunDoctor asks the orchestrator to re-run the config doctor and emit a
// fresh ConfigChecked event. Triggered from the TUI [d] hotkey.
type CmdRunDoctor struct{}

// CmdReloadProfile asks the orchestrator to adopt Config as its published
// snapshot and re-diff the current active profile against it. Sent by the TUI
// after it validated and saved an edit (runtime discovery auto-add, Routing
// Master, split-tunnel editor). Config must be a config.Clone the sender no
// longer touches — the orchestrator treats it as immutable (B119). nil keeps
// the pre-B119 behaviour: re-diff the snapshot already published.
type CmdReloadProfile struct{ Config *config.Config }

// CmdTraceURL asks the orchestrator to explain and probe one URL without
// changing routing state. Triggered from the Routing tab Trace URL input.
type CmdTraceURL struct{ URL string }

// CmdPenalizeCompetingMetrics is an explicit user-triggered Control action.
// The orchestrator may lower the priority of competing VPN-like TUN/IP
// interfaces by setting their Windows InterfaceMetric to Metric. This is never
// emitted by probes or background ownership monitors.
type CmdPenalizeCompetingMetrics struct{ Metric int }

// CmdRestoreCompetingMetrics is the explicit undo of CmdPenalizeCompetingMetrics:
// it asks the orchestrator to flip AutomaticMetric=Enabled on VPN-like
// interfaces whose metric is currently pinned at-or-above Threshold (default
// DefaultCompetingMetric). sing-box's own TUN is never touched. Like its
// counterpart this is user-triggered only.
type CmdRestoreCompetingMetrics struct{ Threshold int }

// CmdDisableCompetingProxyTUNAdapters is an explicit user-triggered Control
// action. The orchestrator may disable active TUN/TAP adapters that belong to
// proxy-style GUI clients in the current profile (Karing/v2rayN/Hiddify/Throne/Happ).
// It is a one-shot manual command, never emitted by background probes.
type CmdDisableCompetingProxyTUNAdapters struct{}

// CmdEnableDisabledProxyTUNAdapters is the explicit manual counterpart to
// CmdDisableCompetingProxyTUNAdapters. It enables disabled TUN/TAP adapters
// that belong to proxy-style GUI clients in the current profile. It is never
// emitted by background probes.
type CmdEnableDisabledProxyTUNAdapters struct{}

// CmdSelectStartupConfig is the startup menu's answer: the config file the
// supervisor must load before it touches anything. It is sent exactly once,
// while the TUI is up but sing-box, the guards and the doctor have not run
// yet, so the supervisor can still swap the whole config it was launched with.
// Path is an absolute path that has already been validated (name + body).
type CmdSelectStartupConfig struct{ Path, Profile string }

// CmdContinueFirstStart lets the interactive first-start screen unblock
// auto-discovery after the user has selected the VPN clients to add to the
// initial config. SelectedClients nil means "use non-interactive defaults";
// an empty slice means "add none".
type CmdContinueFirstStart struct {
	SelectedClients []string
}

func (CmdRestart) commandTag()                          {}
func (CmdShutdown) commandTag()                         {}
func (CmdSwitchProfile) commandTag()                    {}
func (CmdRestartClient) commandTag()                    {}
func (CmdReconnectClient) commandTag()                  {}
func (CmdRunDoctor) commandTag()                        {}
func (CmdReloadProfile) commandTag()                    {}
func (CmdTraceURL) commandTag()                         {}
func (CmdPenalizeCompetingMetrics) commandTag()         {}
func (CmdRestoreCompetingMetrics) commandTag()          {}
func (CmdDisableCompetingProxyTUNAdapters) commandTag() {}
func (CmdEnableDisabledProxyTUNAdapters) commandTag()   {}
func (CmdContinueFirstStart) commandTag()               {}
func (CmdSelectStartupConfig) commandTag()              {}

type Commands struct {
	In chan Command
}

func NewCommands() *Commands {
	return &Commands{In: make(chan Command, 4)}
}
