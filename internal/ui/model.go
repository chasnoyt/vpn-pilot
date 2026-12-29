package ui

import (
	"fmt"
	"image/color"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/charmbracelet/x/ansi"

	"singbox-watchdog/internal/buildinfo"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/configset"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/i18n"
	"singbox-watchdog/internal/probe"
	"singbox-watchdog/internal/routediag"
	"singbox-watchdog/internal/routingmaster"
	"singbox-watchdog/internal/vpnconfig"
	"singbox-watchdog/internal/vpnpolicy"
	"singbox-watchdog/internal/wizard"
)

const (
	logRingCap          = 500
	defaultWidth        = 180
	defaultHeight       = 50
	appTitle            = "VPN Routing Pilot"
	windowTitleText     = "VPN Pilot"
	stabilizationWindow = 3 * time.Second
)

type eventMsg events.Event
type logMsg events.LogEntry
type logBatchMsg []events.LogEntry

// stateBoardMsg is a snapshot of events.StateBoard (B124): the latest state
// event of every key, oldest first. The pump sends one whenever the board
// changes, so whatever bus.Events dropped reaches the model anyway.
type stateBoardMsg []events.Event
type tickMsg time.Time
type systemClientsMsg struct {
	rows     []systemClientRow
	snapshot systemClientDiscoverySnapshot
	at       time.Time
	duration time.Duration
}
type controlSnapshotMsg struct {
	snapshot routediag.Snapshot
	ports    []discover.Port
	profiles []vpnconfig.Profile
	err      error
	at       time.Time
	duration time.Duration
}

// adapterStatsMsg carries one read of Get-NetAdapterStatistics for the
// header bandwidth indicator (T.8) and per-client traffic fallback (T.9).
type adapterStatsMsg struct {
	stats []discover.AdapterStat
	at    time.Time
}

// clashSnapshotMsg carries one read of sing-box's clash_api endpoint for the
// per-client traffic indicator (T.9). Snapshot.Err non-empty means the
// endpoint was not reachable; UI falls back to adapter-level stats then.
type clashSnapshotMsg struct {
	snapshot probe.ClashSnapshot
}

// transparencySnapshotMsg bundles three slow-changing read-only Windows
// snapshots used by the structured-transparency panels: system proxy
// settings (WinHTTP / WinINET / env vars), the hosts file, and the DNS
// resolver cache. Bundled because they refresh on the same low-frequency
// schedule and the panels rendering them share the Diagnose/Control layout.
type transparencySnapshotMsg struct {
	sysProxy discover.SystemProxyInfo
	hosts    []discover.HostsEntry
	dnsCache []discover.DNSCacheEntry
	inbound  []discover.InboundConn
	appEnv   discover.AppEnvInfo
	at       time.Time
}

// ClientRow is the slice of config the TUI needs to render one client row and
// synthesize hints. Populated by main.go from each profile at startup; the
// orchestrator swaps the active slice via ProfileSwitched events.
type ClientRow struct {
	Name            string
	Hint            string
	RunBy           string
	Type            string
	Kind            string
	Color           string
	Path            string
	Args            []string
	Adapter         string
	Port            int
	Stop            string
	ShutdownTimeout time.Duration
	CLI             string
	ConnectArgs     []string
	DisconnectArgs  []string
	Profile         string
	AdapterWatcher  bool
	WaitForUp       time.Duration
}

type clientState struct {
	kind events.Kind
	at   time.Time
}

type model struct {
	width, height int

	// Global (sing-box) row.
	state       events.Kind
	pid         int
	startedAt   time.Time
	attempt     int
	maxRestarts int

	// Profile state.
	activeProfile  string
	profileClients map[string][]ClientRow
	clients        []ClientRow
	clientState    map[string]clientState
	// stateSeq is the last events.StateBoard Seq applied per state key
	// (B124); it makes the board snapshot and bus.Events copies of one
	// transition idempotent and order-safe.
	stateSeq map[string]uint64
	// reloadPending: a saved config still waits for room in the command queue.
	reloadPending            bool
	actionsEmpty             bool
	systemClients            []systemClientRow
	systemClientsAt          time.Time
	systemScanBusy           bool
	controlSnapshot          routediag.Snapshot
	routeTimeline            routediag.Timeline
	controlPorts             []discover.Port
	controlVPNProfiles       []vpnconfig.Profile
	controlSnapshotAt        time.Time
	controlSnapshotErr       string
	controlSnapshotBusy      bool
	controlSnapshotUpdater   controlSnapshotUpdater
	terminalFocused          bool
	autoLiveAdd              bool
	accessGroupProposalShown bool
	lastKeyAt                time.Time

	// Interaction.
	focusIdx             int
	activeTab            dashboardTab
	flowFocus            int
	flowDepth            int
	dashboardDetail      bool
	clientActionExpanded bool
	bodyScroll           int
	// attentionActive routes up/down/enter to the Dashboard "Actions needed"
	// list instead of the stack cards; attentionIdx is the selected row in
	// that list. Toggled by [a]; cleared on tab switch (resetFlow) and after
	// a navigation. Only meaningful on tabDashboard (the only tab that renders
	// the list).
	attentionActive bool
	attentionIdx    int
	// Lenses tab (tabLenses) view state. flowFocus doubles as the tree-row
	// cursor; these hold the collapse map, active lens, and problems filter.
	lensCollapsed    map[string]bool
	lensIndex        int
	lensProblemsOnly bool
	// blockFocus is the active block in two-tier block navigation (Tab/←→
	// between blocks, ↑↓ within). Per-tab; reset on tab switch.
	blockFocus   int
	popup        *popupState
	firstStart   *firstStartModel
	configPicker *configPickerModel
	exiting      bool
	startupPhase loaderPhase

	// Config doctor snapshot. Seeded by Run() from the pre-flight result and
	// refreshed by ConfigChecked events (after CmdRunDoctor or CmdSwitchProfile).
	startupAlerts  []StartupAlert
	configFindings []events.ConfigFinding
	configErrMsg   string
	// configErrCategory tags the kind of ConfigError currently active
	// (mirrors activator.FastFailCategory as plain string). Drives which
	// attention text/alias the owner-attention path renders. Empty means
	// "unknown / legacy" — UI falls back to the historical "fix config.yaml"
	// rendering, identical to the pre-B62 behaviour.
	configErrCategory string
	// configErrDetail carries structured facts for the active ConfigError
	// (e.g. {"port":"18080","process":"node"}). Nil when no metadata is
	// available. Read by attention rendering; never mutated externally.
	configErrDetail map[string]string
	probeFindings   []events.ConfigFinding
	probeAt         time.Time
	egress          events.EgressInfo
	directEgress    events.DirectEgressInfo
	// underlayResources is the latest per-client proxy-underlay resource
	// snapshot (threads/handles, growth rate, recent upstream rejections).
	// Keyed by client name; empty until the first sweep reports.
	underlayResources   []events.UnderlayResourceStat
	underlayResourcesAt time.Time
	// tunnelData is tunnel-health's per-client data-plane verdict
	// (TunnelDataChecked); replaced copy-on-write, see applyTunnelData.
	tunnelData        map[string]events.TunnelDataStat
	runtimeAlerts     []events.ConfigFinding
	stabilizingUntil  time.Time
	stabilizingReason string
	traceInput        textinput.Model
	traceFocused      bool
	traceBusy         bool
	traceResult       events.TraceURLResult

	// Wizard sub-model. nil = dashboard mode; non-nil = wizard owns the
	// screen. cfg + cfgPath are the snapshot handed to wizard.New() when the
	// user presses [w]. They are set by ui.Run; tests that don't exercise
	// the wizard path can leave them zero.
	wizard        *wizard.Model
	routingMaster *routingmaster.Model
	splitTunnel   *splitTunnelModel
	cfg           *config.Config
	cfgPath       string

	logs    []events.LogEntry
	logView viewport.Model // scrollable log pane; content re-set on every append + resize
	// logRendered[i] is renderLogLine(logs[i], logRenderedWidth), or "" for an
	// entry the panel hides. Kept aligned with logs so an append renders one
	// line instead of the whole ring: re-rendering all 500 entries cost 30-50 ms
	// per log line and saturated the UI loop during network outages (722
	// lines/min on 2026-10-02). A length or width mismatch means "stale" and
	// rebuildLogView re-renders everything once.
	logRendered      []string
	logRenderedWidth int
	cmds             chan<- events.Command

	// singboxSpinner animates the status dot while sing-box is Starting or
	// Restarting. It's only ticked when spinnerActive is true — once sing-box
	// reaches Running we stop emitting TickMsgs to avoid a wasted re-render
	// every 80ms in steady state.
	singboxSpinner spinner.Model
	spinnerActive  bool

	frame   *frameCache
	derived *derivedCache
	perf    *uiPerfState

	buildLabel string

	// Bandwidth telemetry — refreshed every tick (1s cadence). Rings hold
	// up to bandwidthRingCap samples of bytes-per-second so a 60s sparkline
	// fits in the header / per-client row.
	prevAdapterStats   []discover.AdapterStat
	prevAdapterStatsAt time.Time
	tunRxRateRing      []float64
	tunTxRateRing      []float64
	adapterRateRings   map[string][]float64 // per-adapter, indexed by Name
	adapterStatsBusy   bool

	// Clash API telemetry. clashClient is built once from cfg in ui.Run via
	// SetClashClient; nil when clash_api is disabled or unreachable. The
	// snapshot is refreshed every clashSnapshotInterval; clientByteRings
	// holds per-outbound (= per-client) rolling totals so the per-client
	// sparkline can render even when individual connections come and go.
	clashClient         *probe.ClashClient
	clashSnapshot       probe.ClashSnapshot
	clashSnapshotAt     time.Time
	clashSnapshotBusy   bool
	prevClashByOutbound map[string]uint64
	clientByteRings     map[string][]float64

	// Slow-changing read-only Windows snapshots shared by the Diagnose
	// sysproxy panel (T.10) and the Control hosts/DNS-cache panel (T.14).
	// Refreshed on transparencySnapshotInterval cadence.
	sysProxy         discover.SystemProxyInfo
	hostsEntries     []discover.HostsEntry
	dnsCacheEntries  []discover.DNSCacheEntry
	inbound          []discover.InboundConn
	appEnv           discover.AppEnvInfo
	appEnvSelKey     string // stable selection key for the App-env master list
	transparencyAt   time.Time
	transparencyBusy bool

	// Recent inbound protocol-handshake mismatches on pilot inbound ports
	// (e.g. a SOCKS client hitting the HTTP http-bridge), pushed from the
	// log-filter pipeline via ProxyHandshakeChecked. Rendered on the System
	// proxy tab's "Proxy handshake errors" panel.
	handshakeMismatches []events.ProxyHandshakeStat
	handshakeMismatchAt time.Time

	// Recent OUTBOUND failures per destination host (underlay egress hop down,
	// dial timeout, refused), pushed from the log-filter pipeline via
	// EgressFailureChecked. Feeds the "Recent egress failures" panel and the
	// Dashboard egress-health line — the symptom an app like git/apt sees.
	egressFailures  []events.EgressFailureStat
	egressFailureAt time.Time
}

// bandwidthRingCap is the per-ring sample budget. 60 samples × 1s tick = 60s
// of history, which fits comfortably in an 8–12 char sparkline window.
const bandwidthRingCap = 60

// pushBandwidthRing appends v to ring, dropping the oldest sample once cap
// is reached. Pure helper — kept package-private since the ring shape is
// not part of any public contract.
func pushBandwidthRing(ring []float64, v float64) []float64 {
	ring = append(ring, v)
	if len(ring) > bandwidthRingCap {
		ring = ring[len(ring)-bandwidthRingCap:]
	}
	return ring
}

// newModel keeps the single-process / headless-legacy path working (no
// profile, no clients). Real runs use newModelWithProfiles.
func newModel(maxRestarts int, cmds chan<- events.Command) model {
	return newModelWithProfiles(maxRestarts, "", nil, cmds)
}

// newModelWithClients is kept for test convenience — it seeds a one-profile
// map and delegates to newModelWithProfiles.
func newModelWithClients(maxRestarts int, activeProfile string, clients []ClientRow, cmds chan<- events.Command) model {
	profiles := map[string][]ClientRow{}
	if activeProfile != "" {
		profiles[activeProfile] = clients
	}
	return newModelWithProfiles(maxRestarts, activeProfile, profiles, cmds)
}

func newModelWithProfiles(maxRestarts int, activeProfile string, profileClients map[string][]ClientRow, cmds chan<- events.Command) model {
	if profileClients == nil {
		profileClients = map[string][]ClientRow{}
	}
	clients := profileClients[activeProfile]
	lv := viewport.New(viewport.WithWidth(defaultWidth-4), viewport.WithHeight(10))
	lv.KeyMap = viewport.KeyMap{} // key routing is handled by handleKey
	lv.SoftWrap = false
	lv.FillHeight = true
	lv.MouseWheelEnabled = false
	sp := newSingBoxSpinner()
	ti := newTraceURLInput()
	return model{
		state:                  events.Starting,
		maxRestarts:            maxRestarts,
		logs:                   make([]events.LogEntry, 0, logRingCap),
		logView:                lv,
		traceInput:             ti,
		activeProfile:          activeProfile,
		profileClients:         profileClients,
		clients:                clients,
		clientState:            make(map[string]clientState, len(clients)),
		stateSeq:               map[string]uint64{},
		lensCollapsed:          map[string]bool{},
		lensIndex:              1, // default to the Owners lens (carries the live tree)
		actionsEmpty:           true,
		width:                  defaultWidth,
		height:                 defaultHeight,
		cmds:                   cmds,
		singboxSpinner:         sp,
		spinnerActive:          true, // initial state is Starting
		controlSnapshotUpdater: newControlSnapshotUpdater(),
		terminalFocused:        true,
		startupPhase:           loaderPhaseStartup,
		frame:                  newFrameCache(),
		derived:                &derivedCache{},
		perf:                   newUIPerfState(),
		buildLabel:             buildinfo.Label(),
	}
}

// newSingBoxSpinner returns the production spinner styled the same yellow as
// the Starting/Restarting text. Unicode is the default; ASCII is only a
// runtime fallback when the console cannot be prepared for UTF-8 output or the
// WATCHDOG_TUI_SPINNER override asks for it.
func newSingBoxSpinner() spinner.Model {
	return newProductionSpinner(CurrentTerminalDiagnostics())
}

func newTraceURLInput() textinput.Model {
	ti := textinput.New()
	ti.Prompt = "url> "
	ti.Placeholder = "https://example.com"
	ti.CharLimit = 256
	ti.SetWidth(64)
	ti.Blur()
	return ti
}

func (m model) Init() tea.Cmd {
	cmds := []tea.Cmd{tea.ClearScreen, tickEvery(time.Second), m.singboxSpinner.Tick}
	// First-install selection needs discovery before routing can start. Normal
	// startup leaves the machine free for preflight and sing-box first.
	if m.firstStart != nil {
		cmds = append(cmds, refreshSystemClientsCmd(m.cfg))
	}
	return tea.Batch(cmds...)
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	m.ensureRuntimeState()
	kind := uiPerfMsgKind(msg)
	start := time.Now()
	if kind == "key" {
		m.noteKeyActivity(start)
	}
	invalidateFrame := m.shouldInvalidateFrameForMsg(msg)
	if _, ok := msg.(frameRedrawMsg); ok {
		m.frame.redrawPending = false
	}
	m.perf.begin(kind, start)
	next, cmd := m.updateCore(msg)
	nm, ok := next.(model)
	if !ok {
		return next, cmd
	}
	nm.ensureRuntimeState()
	nm.perf.finishUpdate(time.Since(start))
	if logs := nm.perf.drainLogs(start, nm.perfContext()); len(logs) > 0 {
		nm.appendLogs(logs)
	}
	if invalidateFrame {
		nm.invalidateFrame()
		if frameUrgentMsg(msg) {
			nm.frame.urgent = true
		}
	}
	if redraw := nm.frameRedrawCmd(time.Now()); redraw != nil {
		cmd = tea.Batch(cmd, redraw)
	}
	return nm, cmd
}

// frameUrgentMsg is user input: its frame renders immediately, never paced.
func frameUrgentMsg(msg tea.Msg) bool {
	switch msg.(type) {
	case tea.KeyMsg, tea.PasteMsg:
		return true
	}
	return false
}

func (m model) updateCore(msg tea.Msg) (tea.Model, tea.Cmd) {
	// DoneMsg from wizard — handle regardless of whether wizard is still set
	// (it returned the msg so we clear it here).
	if done, ok := msg.(wizard.DoneMsg); ok {
		return m.handleWizardDone(done)
	}
	if done, ok := msg.(routingmaster.DoneMsg); ok {
		return m.handleRoutingMasterDone(done)
	}
	if done, ok := msg.(splitTunnelDoneMsg); ok {
		return m.handleSplitTunnelDone(done)
	}
	if done, ok := msg.(firstStartDoneMsg); ok {
		return m.handleFirstStartDone(done)
	}
	if done, ok := msg.(configPickerDoneMsg); ok {
		return m.handleConfigPickerDone(done)
	}

	// Startup config menu owns the screen until the user picks a config: the
	// supervisor is blocked waiting for that answer, so nothing else can make
	// progress anyway. Log/event traffic still lands in the model so the
	// dashboard is populated the moment the menu closes.
	if m.configPicker != nil {
		switch t := msg.(type) {
		case tea.KeyMsg:
			np, cmd := m.configPicker.Update(t)
			m.configPicker = np.(*configPickerModel)
			return m, cmd
		case tea.WindowSizeMsg:
			m.width, m.height = t.Width, t.Height
			return m, tea.ClearScreen
		case tickMsg:
			cmd := m.configPicker.tick(time.Time(t))
			nm, tickCmd := m.handleTick(time.Time(t))
			return nm, tea.Batch(cmd, tickCmd)
		}
		nm, cmd, _ := m.applyBackgroundMsg(msg)
		return nm, cmd
	}

	if m.firstStart != nil {
		switch t := msg.(type) {
		case tea.KeyMsg:
			nf, cmd := m.firstStart.Update(t)
			m.firstStart = nf.(*firstStartModel)
			return m, cmd
		case tea.WindowSizeMsg:
			m.width, m.height = t.Width, t.Height
			return m, tea.ClearScreen
		}
		nm, cmd, _ := m.applyBackgroundMsg(msg)
		return nm, cmd
	}

	// Wizard active: all keystrokes + resize go to wizard; orchestrator
	// events still update dashboard state in the background so the
	// dashboard is fresh when the user returns.
	if m.wizard != nil {
		switch t := msg.(type) {
		case tea.KeyMsg:
			nw, cmd := m.wizard.Update(t)
			m.wizard = nw.(*wizard.Model)
			return m, cmd
		case tea.MouseMsg:
			// Mouse reporting is disabled in the production view; tests can
			// still inject mouse messages, so keep the wizard path inert.
			return m, nil
		case tea.WindowSizeMsg:
			m.width, m.height = t.Width, t.Height
			nw, cmd := m.wizard.Update(t)
			m.wizard = nw.(*wizard.Model)
			// Bubbletea's AltScreen diff-render leaves ghost lines on Windows
			// when the frame shape changes during a resize; ClearScreen forces
			// a full redraw so the dashboard/wizard frame repaints cleanly.
			return m, tea.Batch(tea.ClearScreen, cmd)
		}
		// No flashOnEdge while the wizard is on screen — the user is busy.
		nm, cmd, _ := m.applyBackgroundMsg(msg)
		return nm, cmd
	}

	if m.routingMaster != nil {
		switch t := msg.(type) {
		case tea.KeyMsg:
			nr, cmd := m.routingMaster.Update(t)
			m.routingMaster = nr.(*routingmaster.Model)
			return m, cmd
		case tea.WindowSizeMsg:
			m.width, m.height = t.Width, t.Height
			nr, cmd := m.routingMaster.Update(t)
			m.routingMaster = nr.(*routingmaster.Model)
			return m, tea.Batch(tea.ClearScreen, cmd)
		}
		nm, cmd, _ := m.applyBackgroundMsg(msg)
		return nm, cmd
	}

	if m.splitTunnel != nil {
		switch t := msg.(type) {
		case tea.KeyMsg:
			nm, cmd := m.splitTunnel.Update(t)
			m.splitTunnel = nm.(*splitTunnelModel)
			return m, cmd
		case tea.WindowSizeMsg:
			m.width, m.height = t.Width, t.Height
			nm, cmd := m.splitTunnel.Update(t)
			m.splitTunnel = nm.(*splitTunnelModel)
			return m, tea.Batch(tea.ClearScreen, cmd)
		}
		nm, cmd, _ := m.applyBackgroundMsg(msg)
		return nm, cmd
	}

	switch msg := msg.(type) {

	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.rebuildLogView()
		// Force a full redraw on resize — Bubbletea's diff-render can leave
		// top-line ghosts on Windows when the frame shape changes.
		return m, tea.ClearScreen

	case tea.KeyMsg:
		if m.traceFocused {
			return m.handleTraceInputKey(msg)
		}
		nm, cmd := m.handleKey(msg)
		return nm, cmd

	case eventMsg:
		// The dashboard is the one screen that flashes on the edge into a
		// non-empty "Actions needed"; an editor on top means the user is busy
		// elsewhere.
		ev := events.Event(msg)
		nm, cmd := m.applyEventMsg(ev)
		if ev.Kind != events.Shutdown {
			nm.flashOnEdge()
		}
		return nm, cmd

	case stateBoardMsg:
		nm, cmd := m.applyStateBoard(msg)
		nm.flashOnEdge()
		return nm, cmd

	case systemClientsMsg:
		// Discovery follow-ups (access-group proposal, auto-add of newly found
		// clients) belong to the dashboard only: an open editor works on its
		// own config clone and must not race a background save.
		m.applySystemClientsMsg(msg)
		m.maybeSuggestAccessGroups(msg.snapshot)
		return m, m.maybeAutoAddDiscoveredClients(msg.snapshot)
	}
	nm, cmd, _ := m.applyBackgroundMsg(msg)
	return nm, cmd
}

// applyBackgroundMsg absorbs the messages that keep arriving whichever screen
// owns the keyboard: bus events and log lines, the clock and spinner ticks,
// the results of the periodic refreshes and of one-shot background actions.
// Every screen — dashboard, wizard, Routing Master, split-tunnel editor,
// first-start wait and the startup config picker — falls through to it after
// its own key / mouse / resize handling, so a message type is wired exactly
// once. Until 2026-09-27 each editor branch carried its own copy of this
// list and they had drifted: sysProxyActionMsg was handled only on the
// dashboard, so a System-proxy action that finished while an editor was open
// left no log line and no immediate panel refresh. handled=false means the
// message is none of these and the caller decides.
func (m model) applyBackgroundMsg(msg tea.Msg) (model, tea.Cmd, bool) {
	switch t := msg.(type) {
	case tea.FocusMsg:
		m.terminalFocused = true
		return m, nil, true
	case tea.BlurMsg:
		m.terminalFocused = false
		return m, nil, true
	case eventMsg:
		nm, cmd := m.applyEventMsg(events.Event(t))
		return nm, cmd, true
	case stateBoardMsg:
		nm, cmd := m.applyStateBoard(t)
		return nm, cmd, true
	case logMsg:
		m.appendLog(events.LogEntry(t))
		return m, nil, true
	case logBatchMsg:
		m.appendLogs([]events.LogEntry(t))
		return m, nil, true
	case tickMsg:
		next, cmd := m.handleTick(time.Time(t))
		return next.(model), cmd, true
	case spinner.TickMsg:
		next, cmd := m.updateSpinner(t)
		return next.(model), cmd, true
	case systemClientsMsg:
		m.applySystemClientsMsg(t)
		return m, nil, true
	case controlSnapshotMsg:
		m.applyControlSnapshotMsg(t)
		return m, nil, true
	case adapterStatsMsg:
		m.applyAdapterStatsMsg(t)
		return m, nil, true
	case clashSnapshotMsg:
		m.applyClashSnapshotMsg(t)
		return m, nil, true
	case transparencySnapshotMsg:
		m.applyTransparencySnapshotMsg(t)
		return m, nil, true
	case sysProxyActionMsg:
		nm, cmd := m.applySysProxyActionMsg(t)
		return nm, cmd, true
	case reloadRetryMsg:
		cmd := m.retryReload()
		return m, cmd, true
	}
	return m, nil, false
}

// applyEventMsg folds one bus event into the model: quit on Shutdown,
// otherwise restart the spinner when the stack has just started animating.
// A state event already applied (same or older board Seq for its key) is
// skipped: the board snapshot and bus.Events deliver the same transition
// twice, and a late copy must never roll the key back (B124).
func (m model) applyEventMsg(ev events.Event) (model, tea.Cmd) {
	if !m.acceptStateEvent(ev) {
		return m, nil
	}
	prevSpinner := m.spinnerActive
	m.applyEvent(ev)
	if ev.Kind == events.Shutdown {
		return m, tea.Quit
	}
	return m, spinnerRestartCmd(&m, prevSpinner)
}

// applyStateBoard applies every board entry the model has not seen yet, in
// board order. This is the convergence path: after it, profile, handed-over
// config and every lifecycle state equal the supervisor's latest, however
// many bus.Events copies were dropped on the way.
func (m model) applyStateBoard(board stateBoardMsg) (model, tea.Cmd) {
	var cmds []tea.Cmd
	for _, ev := range board {
		var cmd tea.Cmd
		m, cmd = m.applyEventMsg(ev)
		if cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	return m, tea.Batch(cmds...)
}

// acceptStateEvent reports whether ev should be applied and, for a board
// event, remembers its Seq. Events that never went through the board (Seq 0:
// telemetry, tests, legacy producers) are always accepted.
func (m *model) acceptStateEvent(ev events.Event) bool {
	if ev.Seq == 0 {
		return true
	}
	key, ok := events.StateKey(ev)
	if !ok {
		return true
	}
	if m.stateSeq == nil {
		m.stateSeq = map[string]uint64{}
	}
	if ev.Seq <= m.stateSeq[key] {
		return false
	}
	m.stateSeq[key] = ev.Seq
	return true
}

func (m *model) applySystemClientsMsg(msg systemClientsMsg) {
	m.systemClients = msg.rows
	m.systemClientsAt = msg.at
	m.systemScanBusy = false
	m.ensureRuntimeState()
	m.perf.noteDiscovery(msg.duration, msg.at)
	if m.firstStart != nil {
		m.firstStart.setRows(msg.rows, m.systemScanBusy)
	}
	if m.routingMaster != nil {
		m.routingMaster.SetSnapshot(m.routingMasterSnapshot(msg.snapshot))
	}
}

func (m *model) applyControlSnapshotMsg(msg controlSnapshotMsg) {
	m.controlSnapshot = msg.snapshot
	m.controlPorts = append([]discover.Port(nil), msg.ports...)
	m.controlVPNProfiles = append([]vpnconfig.Profile(nil), msg.profiles...)
	m.controlSnapshotAt = msg.at
	m.controlSnapshotBusy = false
	m.controlSnapshotErr = ""
	if msg.err != nil {
		m.controlSnapshotErr = msg.err.Error()
	}
	// Feed the route-ownership timeline. Record() is a no-op when the
	// IPv4 default-route winner has not changed since the last recorded
	// transition, so steady state never consumes ring-buffer slots.
	m.routeTimeline.Record(msg.snapshot, msg.at)
	m.perf.noteDiscovery(msg.duration, msg.at)
}

func (m model) shouldInvalidateFrameForMsg(msg tea.Msg) bool {
	switch t := msg.(type) {
	case tea.FocusMsg, tea.BlurMsg:
		return false
	case frameRedrawMsg:
		// Only wakes a render the cache already holds as dirty.
		return false
	case tea.KeyMsg:
		if m.wizard != nil || m.routingMaster != nil || m.splitTunnel != nil || m.traceFocused || m.firstStart != nil {
			return true
		}
		if m.activeTab == tabControl && (shortcut(t) == "x" || shortcut(t) == "z" || shortcut(t) == "v") {
			return true
		}
		if m.activeTab == tabSysProxy && (shortcut(t) == "s" || shortcut(t) == "x") {
			return true
		}
		return keyIntent(t, m.popup != nil) != intentNone
	default:
		return true
	}
}

func (m model) perfContext() uiPerfContext {
	return uiPerfContext{
		Tab:            dashboardTabPerfName(m.activeTab),
		Width:          m.width,
		Height:         m.height,
		Logs:           len(m.logs),
		Clients:        len(m.clients),
		SystemScanBusy: m.systemScanBusy,
	}
}

func dashboardTabPerfName(tab dashboardTab) string {
	switch tab {
	case tabRouting:
		return "routing"
	case tabConflicts:
		return "conflicts"
	case tabControl:
		return "control"
	case tabConnections:
		return "connections"
	case tabSysProxy:
		return "sysproxy"
	default:
		return "clients"
	}
}

func (m model) handleTick(now time.Time) (tea.Model, tea.Cmd) {
	m.expireFailurePanels(now)
	cmds := []tea.Cmd{tickEvery(time.Second)}
	if m.exiting || m.configPicker != nil || (m.isLoading() && m.firstStart == nil) ||
		(!m.startedAt.IsZero() && now.Before(m.startedAt.Add(startupSnapshotDelay))) {
		return m, tea.Batch(cmds...)
	}
	// At most one expensive automatic scan at a time, with the next scan
	// dispatched on a later tick. Cheap bandwidth reads remain independent.
	if !m.systemScanBusy && !m.controlSnapshotBusy && !m.transparencyBusy {
		switch {
		case m.shouldStartSystemClientScan(now):
			m.systemScanBusy = true
			cmds = append(cmds, refreshSystemClientsCmd(m.cfg))
		case m.firstStart == nil && m.shouldStartControlSnapshotScan(now):
			m.controlSnapshotBusy = true
			cmds = append(cmds, refreshControlSnapshotCmd())
		case m.firstStart == nil && m.shouldStartTransparencyScan(now):
			m.transparencyBusy = true
			cmds = append(cmds, refreshTransparencySnapshotCmd())
		}
	}
	if m.firstStart != nil {
		return m, tea.Batch(cmds...)
	}
	if m.shouldStartAdapterStatsScan(now) {
		m.adapterStatsBusy = true
		cmds = append(cmds, refreshAdapterStatsCmd())
	}
	if m.shouldStartClashSnapshotScan(now) {
		m.clashSnapshotBusy = true
		cmds = append(cmds, refreshClashSnapshotCmd(m.clashClient))
	}
	return m, tea.Batch(cmds...)
}

// Let sing-box finish bringing up its routing surface before warming UI data.
const startupSnapshotDelay = 3 * time.Second

// shouldStartTransparencyScan throttles the bundled WinHTTP/WinINET/hosts/
// DNS-cache read to transparencySnapshotInterval AND restricts all
// scans to the only tabs that actually render the data: System proxy (the
// WinHTTP/WinINET/env panel + control actions), Control (hosts/DNS-cache
// panel), and Connections (legacy live-traffic surface). Cold reads also wait
// until a consuming tab is visible; they include a PowerShell DNS-cache read.
//
// The 10s human-timescale cadence remains; gating on top of it eliminates
// the last hot-path PowerShell spawn (`Get-DnsClientCache`) when neither
// panel is visible — Dashboard, Diagnose, and Edit-routes tabs no longer
// pay it.
func (m model) shouldStartTransparencyScan(now time.Time) bool {
	if m.transparencyBusy || !m.terminalFocused {
		return false
	}
	if m.activeTab != tabConnections && m.activeTab != tabControl && m.activeTab != tabSysProxy {
		return false
	}
	return m.transparencyAt.IsZero() || now.Sub(m.transparencyAt) >= transparencySnapshotInterval
}

const transparencySnapshotInterval = 10 * time.Second

// shouldStartAdapterStatsScan throttles Get-NetAdapterStatistics to roughly
// one refresh per tick. Adapter stats reads are cheap (~50ms) so the throttle
// only avoids overlapping reads on slow systems.
func (m model) shouldStartAdapterStatsScan(now time.Time) bool {
	if m.adapterStatsBusy {
		return false
	}
	return m.prevAdapterStatsAt.IsZero() || now.Sub(m.prevAdapterStatsAt) >= time.Second
}

// shouldStartClashSnapshotScan throttles clash_api reads to clashSnapshotInterval.
// Faster than this would burn CPU rendering /connections JSON; slower would
// look stale in the per-client sparkline.
func (m model) shouldStartClashSnapshotScan(now time.Time) bool {
	if m.clashClient == nil || m.clashSnapshotBusy {
		return false
	}
	return m.clashSnapshotAt.IsZero() || now.Sub(m.clashSnapshotAt) >= clashSnapshotInterval
}

const clashSnapshotInterval = 2 * time.Second

func (m model) systemClientRefreshInterval() time.Duration {
	if !m.terminalFocused {
		return systemClientUnfocusedRefreshInterval
	}
	return systemClientRefreshInterval
}

func (m model) shouldStartSystemClientScan(now time.Time) bool {
	if m.systemScanBusy {
		return false
	}
	if !m.lastKeyAt.IsZero() && now.Sub(m.lastKeyAt) < systemClientKeyIdleDelay {
		return false
	}
	return m.systemClientsAt.IsZero() || now.Sub(m.systemClientsAt) >= m.systemClientRefreshInterval()
}

func (m *model) noteKeyActivity(at time.Time) {
	m.lastKeyAt = at
}

func (m model) startManualSystemClientScan(now time.Time) (model, tea.Cmd) {
	if m.systemScanBusy {
		m.appendLog(events.LogEntry{
			At:     now,
			Level:  events.LvlInfo,
			Source: events.SrcUI,
			Msg:    "system client discovery already running",
		})
		return m, nil
	}
	m.systemScanBusy = true
	m.appendLog(events.LogEntry{
		At:     now,
		Level:  events.LvlInfo,
		Source: events.SrcUI,
		Msg:    "system client discovery refresh started",
	})
	return m, refreshSystemClientsCmd(m.cfg)
}

var (
	autoAppendValidFn = wizard.AutoAppendValidWithSystem
	saveConfigFileFn  = wizard.Save
)

func (m *model) maybeAutoAddDiscoveredClients(snapshot systemClientDiscoverySnapshot) tea.Cmd {
	if !m.autoLiveAdd || m.cfg == nil || m.cfg.Supervisor.FixedClients || m.cfgPath == "" || m.firstStart != nil || m.isLoading() {
		return nil
	}
	summary := autoAppendValidFn(m.cfg, snapshot.wizardSystem())
	if len(summary.Clients) == 0 {
		return nil
	}
	backupPath, err := saveConfigFileFn(m.cfg, m.cfgPath)
	if err != nil {
		m.appendLog(events.LogEntry{
			At:     time.Now(),
			Level:  events.LvlError,
			Source: events.SrcUI,
			Msg:    "runtime discovery auto-add failed: " + err.Error(),
		})
		return nil
	}
	m.profileClients = profileClientRowsFromConfig(m.cfg)
	msg := "runtime discovery auto-added clients: " + strings.Join(summary.Clients, ",")
	if backupPath != "" {
		msg += " backup=" + backupPath
	}
	m.appendLog(events.LogEntry{At: time.Now(), Level: events.LvlInfo, Source: events.SrcUI, Msg: msg})
	return m.requestReload()
}

func (m *model) maybeSuggestAccessGroups(snapshot systemClientDiscoverySnapshot) {
	if m.accessGroupProposalShown || m.cfg == nil || len(m.cfg.AccessGroups) > 0 || len(snapshot.vpnProfiles) == 0 {
		return
	}
	client := preferredTunnelClientForAccessGroup(m.cfg)
	if client == "" {
		return
	}
	proposal, ok := vpnpolicy.BuildAccessGroupProposal("corporate", client, snapshot.vpnProfiles)
	if !ok {
		return
	}
	m.accessGroupProposalShown = true
	m.addRuntimeAlert(events.ConfigFinding{
		Level:   cfgLevelWarn,
		Field:   "runtime.access_groups.proposal",
		Message: "VPN config hints can initialize split routing access groups",
		Suggestion: fmt.Sprintf(
			"proposal: create access_groups.corporate via %s from discovered VPN hints (%d domains, %d routes, %d DNS); open [w] to review/apply policy",
			proposal.Group.Via, len(proposal.Group.Domains), len(proposal.Group.IPCidrs), len(proposal.Group.DNS.Servers)),
	})
}

func (m model) routingMasterSnapshot(snapshot systemClientDiscoverySnapshot) routingmaster.Snapshot {
	clients := make([]routingmaster.Client, 0, len(m.clients))
	for _, c := range m.clients {
		st := m.clientState[c.Name].kind
		clients = append(clients, routingmaster.Client{
			Name:   c.Name,
			RunBy:  c.RunBy,
			Type:   c.Type,
			Kind:   config.NormalizeKind(c.Kind),
			Source: clientSourceStr(c),
			State:  runtimeStateLabel(st),
			Risky:  !stateIsHealthy(st),
		})
	}
	discovered := make([]routingmaster.DiscoveredClient, 0, len(m.systemClients))
	for _, r := range m.systemClients {
		if len(r.ConfigNames) > 0 {
			continue
		}
		status := m.systemClientDisplayStatus(r)
		discovered = append(discovered, routingmaster.DiscoveredClient{
			Name:        r.Name,
			RunBy:       r.RunBy,
			Type:        r.Type,
			Kind:        config.NormalizeKind(r.Kind),
			Status:      systemClientStatusLabel(status),
			Signals:     append([]string(nil), r.Signals...),
			ConfigNames: append([]string(nil), r.ConfigNames...),
		})
	}
	proposals := m.routingMasterProposals(snapshot)
	return routingmaster.Snapshot{
		ActiveProfile:      m.activeProfile,
		Clients:            clients,
		Discovered:         discovered,
		Proposals:          proposals,
		PreRoutingWarnings: m.preRoutingWarnings(),
		Scanning:           m.systemScanBusy,
	}
}

func (m model) preRoutingWarnings() []string {
	var out []string
	for _, f := range m.configFindings {
		if !isPreRoutingFinding(f) || f.Level < cfgLevelWarn {
			continue
		}
		text := strings.TrimSpace(f.Message)
		if text == "" {
			text = strings.TrimSpace(f.Suggestion)
		}
		if text != "" {
			out = append(out, text)
		}
	}
	return out
}

func (m model) routingMasterProposals(snapshot systemClientDiscoverySnapshot) []routingmaster.Proposal {
	if len(snapshot.vpnProfiles) == 0 {
		return nil
	}
	client := m.preferredActiveTunnelClient()
	if client == "" {
		client = preferredTunnelClientForAccessGroup(m.cfg)
	}
	if client == "" {
		return nil
	}
	proposal, ok := vpnpolicy.BuildAccessGroupProposal("corporate", client, snapshot.vpnProfiles)
	if !ok {
		return nil
	}
	return []routingmaster.Proposal{{
		Name:   proposal.Name,
		Group:  proposal.Group,
		Source: "vpn profile hints",
	}}
}

func (m model) preferredActiveTunnelClient() string {
	for _, want := range []string{config.KindOpenVPN, config.KindCisco} {
		for _, c := range m.clients {
			if c.Type == config.TypeTunnel && config.NormalizeKind(c.Kind) == want {
				return c.Name
			}
		}
	}
	for _, c := range m.clients {
		if c.Type == config.TypeTunnel {
			return c.Name
		}
	}
	return ""
}

func runtimeStateLabel(k events.Kind) string {
	switch k {
	case events.Running:
		return "up"
	case events.Starting, events.Restarting:
		return k.String()
	case events.Frozen:
		return "frozen"
	case events.Exited, events.ClientUnavailable:
		return "down"
	case events.ConfigError:
		return "config_error"
	default:
		return "unknown"
	}
}

func systemClientStatusLabel(st systemClientStatus) string {
	switch st {
	case systemClientRunning:
		return "running"
	case systemClientPresent:
		return "present"
	case systemClientInstalled:
		return "installed"
	case systemClientConfigured:
		return "configured"
	case systemClientMissing:
		return "missing"
	default:
		return "unknown"
	}
}

func preferredTunnelClientForAccessGroup(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	profile := cfg.DefaultProfile
	members := cfg.Profiles[profile]
	for _, want := range []string{config.KindOpenVPN, config.KindCisco} {
		for _, name := range members {
			spec := cfg.Clients[name]
			if spec.Type == config.TypeTunnel && config.NormalizeKind(spec.Kind) == want {
				return name
			}
		}
	}
	for _, name := range members {
		spec := cfg.Clients[name]
		if spec.Type == config.TypeTunnel {
			return name
		}
	}
	return ""
}

// updateSpinner drives the spinner's internal frame counter. It only emits a
// follow-up Tick command while spinnerActive is true; when Running arrives we
// stop scheduling Ticks and the spinner quietly goes idle until the next
// Starting/Restarting transition.
func (m model) updateSpinner(msg spinner.TickMsg) (tea.Model, tea.Cmd) {
	if !m.shouldAnimateStack() {
		m.spinnerActive = false
		return m, nil
	}
	m.spinnerActive = true
	var cmd tea.Cmd
	m.singboxSpinner, cmd = m.singboxSpinner.Update(msg)
	return m, cmd
}

// spinnerRestartCmd returns a fresh Tick command when applyEvent has just
// transitioned spinnerActive from false to true. Without this, spinnerActive
// would be set but no Tick would be scheduled until the next user-driven
// event, making the glyph appear frozen at its previous frame.
func spinnerRestartCmd(m *model, prevActive bool) tea.Cmd {
	m.spinnerActive = m.shouldAnimateStack()
	if !prevActive && m.spinnerActive {
		return m.singboxSpinner.Tick
	}
	return nil
}

// handleWizardDone folds the wizard exit signal back into the dashboard: clear
// the wizard handle, optionally log the save warning, and — when the user
// asked for it — push a shutdown command so errgroup unwinds and the user can
// relaunch with the new config. Intentionally no hot-reload: too many
// orchestrator edge-cases for C4.
func (m model) handleWizardDone(done wizard.DoneMsg) (model, tea.Cmd) {
	// B119: the wizard edited a Clone of m.cfg; adopt it only on save, so a
	// cancelled or half-typed edit never reaches the working copy.
	if done.Saved && m.wizard != nil {
		if saved := m.wizard.Config(); saved != nil {
			m.cfg = saved
			m.profileClients = profileClientRowsFromConfig(m.cfg)
		}
	}
	m.wizard = nil
	if done.Saved {
		m.appendLog(events.LogEntry{
			At:     time.Now(),
			Level:  events.LvlWarn,
			Source: events.SrcUI,
			Msg:    "config saved to disk; running orchestrator still uses the previous config — restart to apply",
		})
	}
	if done.RestartRequested {
		return m.requestShutdown()
	}
	return m, nil
}

func (m model) handleRoutingMasterDone(done routingmaster.DoneMsg) (model, tea.Cmd) {
	// B119: adopt the editor's Clone only after a successful save.
	if done.Saved && m.routingMaster != nil {
		if saved := m.routingMaster.Config(); saved != nil {
			m.cfg = saved
			m.profileClients = profileClientRowsFromConfig(m.cfg)
		}
	}
	m.routingMaster = nil
	var cmd tea.Cmd
	if done.Saved {
		msg := "routing policy saved; reloading active profile"
		if done.BackupPath != "" {
			msg += " backup=" + done.BackupPath
		}
		m.appendLog(events.LogEntry{
			At:     time.Now(),
			Level:  events.LvlInfo,
			Source: events.SrcUI,
			Msg:    msg,
		})
		cmd = m.requestReload()
	}
	return m, cmd
}

func (m model) handleSplitTunnelDone(done splitTunnelDoneMsg) (model, tea.Cmd) {
	editor := m.splitTunnel
	m.splitTunnel = nil
	if !done.Saved {
		return m, nil
	}
	// B119: adopt the editor's Clone only after a successful save.
	if editor != nil && editor.cfg != nil {
		m.cfg = editor.cfg
		m.profileClients = profileClientRowsFromConfig(m.cfg)
	}
	msg := "split-tunnel outbounds saved; reloading active profile"
	if done.BackupPath != "" {
		msg += " backup=" + done.BackupPath
	}
	m.appendLog(events.LogEntry{
		At:     time.Now(),
		Level:  events.LvlInfo,
		Source: events.SrcUI,
		Msg:    msg,
	})
	cmd := m.requestReload()
	return m, cmd
}

// handleConfigPickerDone closes the startup menu and hands the choice to the
// supervisor, which is parked on it before it starts anything. The command
// queue is drained by watchPreflightCommands at this point, so a full queue
// would mean the supervisor is already gone — fall back to quitting rather
// than leaving the user on a menu nobody is listening to.
func (m model) handleConfigPickerDone(done configPickerDoneMsg) (model, tea.Cmd) {
	m.configPicker = nil
	if done.Quit {
		return m.requestShutdown()
	}
	m.startupPhase = loaderPhaseStartup
	m.spinnerActive = true
	select {
	case m.cmds <- events.CmdSelectStartupConfig{Path: done.Path, Profile: done.Profile}:
		return m, m.singboxSpinner.Tick
	default:
		return m, tea.Quit
	}
}

func (m model) handleFirstStartDone(done firstStartDoneMsg) (model, tea.Cmd) {
	m.firstStart = nil
	if done.Quit {
		return m.requestShutdown()
	}
	m.startupPhase = loaderPhaseFirstStartInit
	m.spinnerActive = true
	select {
	case m.cmds <- events.CmdContinueFirstStart{SelectedClients: done.SelectedClients}:
		return m, m.singboxSpinner.Tick
	default:
		// The supervisor waits for this answer and nothing else; see
		// handleConfigPickerDone.
		return m, tea.Quit
	}
}

func (m model) handleKey(msg tea.KeyMsg) (model, tea.Cmd) {
	if m.popup != nil && m.popup.isHelp() {
		page := maxInt(1, m.height-8)
		switch shortcut(msg) {
		case "up", "k":
			m.scrollHelp(-1)
			return m, nil
		case "down", "j":
			m.scrollHelp(1)
			return m, nil
		case "pgup":
			m.scrollHelp(-page)
			return m, nil
		case "pgdown", "pgdn":
			m.scrollHelp(page)
			return m, nil
		}
	}
	if nm, cmd, handled := m.handleSysProxyActionKey(msg); handled {
		return nm, cmd
	}
	if nm, cmd, handled := m.handleAppEnvNavKey(msg); handled {
		return nm, cmd
	}
	if shortcut(msg) == "x" && m.popup == nil && m.activeTab == tabControl {
		select {
		case m.cmds <- events.CmdPenalizeCompetingMetrics{Metric: controlMetricTarget}:
			m.appendLog(events.LogEntry{
				At:     time.Now(),
				Level:  events.LvlInfo,
				Source: events.SrcUI,
				Msg:    fmt.Sprintf("control action queued: set competing VPN-like interface metrics to %d", controlMetricTarget),
			})
		default:
			m.appendLog(events.LogEntry{
				At:     time.Now(),
				Level:  events.LvlWarn,
				Source: events.SrcUI,
				Msg:    "control action not queued: command queue is full",
			})
		}
		return m, nil
	}
	if shortcut(msg) == "z" && m.popup == nil && m.activeTab == tabControl {
		select {
		case m.cmds <- events.CmdRestoreCompetingMetrics{Threshold: controlMetricTarget}:
			m.appendLog(events.LogEntry{
				At:     time.Now(),
				Level:  events.LvlInfo,
				Source: events.SrcUI,
				Msg:    fmt.Sprintf("control action queued: restore AutomaticMetric on VPN-like interfaces (threshold=%d)", controlMetricTarget),
			})
		default:
			m.appendLog(events.LogEntry{
				At:     time.Now(),
				Level:  events.LvlWarn,
				Source: events.SrcUI,
				Msg:    "control action not queued: command queue is full",
			})
		}
		return m, nil
	}
	if shortcut(msg) == "v" && m.popup == nil && m.activeTab == tabControl {
		select {
		case m.cmds <- events.CmdDisableCompetingProxyTUNAdapters{}:
			m.appendLog(events.LogEntry{
				At:     time.Now(),
				Level:  events.LvlInfo,
				Source: events.SrcUI,
				Msg:    "control action queued: disable active proxy-client TUN adapters",
			})
		default:
			m.appendLog(events.LogEntry{
				At:     time.Now(),
				Level:  events.LvlWarn,
				Source: events.SrcUI,
				Msg:    "control action not queued: command queue is full",
			})
		}
		return m, nil
	}
	if shortcut(msg) == "u" && m.popup == nil && m.activeTab == tabControl {
		select {
		case m.cmds <- events.CmdEnableDisabledProxyTUNAdapters{}:
			m.appendLog(events.LogEntry{
				At:     time.Now(),
				Level:  events.LvlInfo,
				Source: events.SrcUI,
				Msg:    "control action queued: enable disabled proxy-client TUN adapters",
			})
		default:
			m.appendLog(events.LogEntry{
				At:     time.Now(),
				Level:  events.LvlWarn,
				Source: events.SrcUI,
				Msg:    "control action not queued: command queue is full",
			})
		}
		return m, nil
	}
	if shortcut(msg) == "f" && m.popup == nil && m.activeTab == tabLenses {
		m.lensProblemsOnly = !m.lensProblemsOnly
		m = m.lensFocusFirstProblem()
		return m, nil
	}
	if shortcut(msg) == "g" && m.popup == nil && m.activeTab == tabLenses {
		m.lensIndex = (m.lensIndex + 1) % len(hybridLensNames)
		return m, nil
	}
	// Two-tier block navigation (tabLenses): Tab/←→ move focus BETWEEN blocks;
	// ↑↓ (handled below) move rows WITHIN the active block. Gated to tabLenses
	// so the other tabs keep their current focus behaviour untouched.
	if m.popup == nil && m.activeTab == tabLenses {
		switch shortcut(msg) {
		case "tab", "right", "l":
			m.blockFocus = (m.blockFocus + 1) % lensBlockCount
			return m, nil
		case "shift+tab", "left", "h":
			m.blockFocus = (m.blockFocus + lensBlockCount - 1) % lensBlockCount
			return m, nil
		}
	}
	switch keyIntent(msg, m.popup != nil) {
	case intentQuit:
		return m.requestShutdown()
	case intentRestart:
		m.sendCommand(events.CmdRestart{}, "restart sing-box")
	case intentClear:
		m.clearLogs()
	case intentRestartFocused:
		if name, ok := m.restartTarget(); ok {
			m.sendCommand(events.CmdRestartClient{Name: name}, "restart "+name)
		}
	case intentRunDoctor:
		m.sendCommand(events.CmdRunDoctor{}, "config checks")
	case intentOpenWizard:
		if m.cfg != nil && m.cfgPath != "" && m.popup == nil {
			// B119: sub-editors work on a Clone and are adopted on save only.
			m.wizard = wizard.New(m.cfg.Clone(), m.cfgPath)
		}
	case intentOpenRoutingMaster:
		if m.cfg != nil && m.cfgPath != "" && m.popup == nil {
			m.systemScanBusy = true
			snap := m.routingMasterSnapshot(systemClientDiscoverySnapshot{})
			snap.Scanning = true
			m.routingMaster = routingmaster.New(m.cfg.Clone(), m.cfgPath, snap, saveConfigFileFn)
			return m, refreshSystemClientsCmd(m.cfg)
		}
	case intentOpenSplitTunnel:
		if m.cfg != nil && m.cfgPath != "" && m.popup == nil {
			m.splitTunnel = newSplitTunnelModel(m.cfg.Clone(), m.cfgPath, saveConfigFileFn)
		}
	case intentTraceFocus:
		if m.popup == nil {
			m.activeTab = tabRouting
			m.traceFocused = true
			return m, m.traceInput.Focus()
		}
	case intentPerfToggle:
		m.ensureRuntimeState()
		m.perf.visible = !m.perf.visible
	case intentHelp:
		if m.popup == nil {
			m.popup = buildHelpPopup(m.activeTab)
		} else if m.popup.isHelp() {
			m.popup = nil
		}
	case intentRefreshDiscovery:
		if m.activeTab == tabControl {
			return m.startManualControlSnapshotScan(time.Now())
		}
		return m.startManualSystemClientScan(time.Now())
	case intentFocusUp:
		m.moveActiveRow(-1)
	case intentFocusDown:
		m.moveActiveRow(1)
	case intentActionsFocus:
		if m.popup == nil && m.activeTab == tabDashboard {
			m.toggleAttentionFocus()
		}
	case intentFlowEnter:
		m.enterFlow()
	case intentToggleExpand:
		m.toggleExpandFocused()
	case intentFlowBack:
		m.backFlow()
	case intentProfilePopup:
		if len(m.profileClients) > 0 {
			names := make([]string, 0, len(m.profileClients))
			for name := range m.profileClients {
				names = append(names, name)
			}
			m.popup = newProfilePopup(names, m.activeProfile)
		}
	case intentPopupSelect:
		if m.popup != nil {
			if chosen := m.popup.current(); chosen != "" && chosen != m.activeProfile {
				if !m.sendCommand(events.CmdSwitchProfile{Name: chosen}, fmt.Sprintf("switch to profile %q", chosen)) {
					return m, nil // keep the popup: Enter repeats the choice
				}
			}
			m.popup = nil
		}
	case intentPopupDismiss:
		m.popup = nil
	case intentScrollUp:
		m.scrollBody(-maxInt(1, m.height-8))
	case intentScrollDown:
		m.scrollBody(maxInt(1, m.height-8))
	case intentLogScrollUp:
		m.logView.ScrollUp(m.logView.Height())
	case intentLogScrollDown:
		m.logView.ScrollDown(m.logView.Height())
	case intentTabDashboard:
		return m.activateDashboardTab(tabDashboard, time.Now())
	case intentTabRouting:
		return m.activateDashboardTab(tabRouting, time.Now())
	case intentTabConflicts:
		return m.activateDashboardTab(tabConflicts, time.Now())
	case intentTabControl:
		return m.activateDashboardTab(tabControl, time.Now())
	case intentTabConnections:
		return m.activateDashboardTab(tabConnections, time.Now())
	case intentTabLenses:
		return m.activateDashboardTab(tabLenses, time.Now())
	case intentTabSysProxy:
		return m.activateDashboardTab(tabSysProxy, time.Now())
	case intentTabPrev:
		return m.activateDashboardTab(m.activeTab.prev(), time.Now())
	case intentTabNext:
		return m.activateDashboardTab(m.activeTab.next(), time.Now())
	}
	return m, nil
}

func (m model) handleTraceInputKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	sc := shortcut(msg)
	// Preset hotkeys [1]/[2]/[3] fire only when the input is empty so that
	// a user typing a real URL beginning with a digit (e.g. "1.1.1.1")
	// keeps the digit. Once a preset is picked, the URL is filled and the
	// trace runs immediately — no extra Enter required.
	if strings.TrimSpace(m.traceInput.Value()) == "" {
		for _, p := range tracePresetList() {
			if sc == p.Key {
				return m.runTracePreset(p.URL)
			}
		}
	}
	switch sc {
	case "ctrl+c":
		m.traceInput.Blur()
		m.traceFocused = false
		return m.handleKey(msg)
	case "esc":
		m.traceInput.Blur()
		m.traceFocused = false
		return m, nil
	case "enter":
		raw := strings.TrimSpace(m.traceInput.Value())
		if raw == "" {
			m.traceBusy = false
			m.traceResult = events.TraceURLResult{
				URL: raw,
				At:  time.Now(),
				Steps: []events.TraceURLStep{{
					Name:   "parse",
					Status: events.TraceStepError,
					Error:  "URL is empty",
				}},
			}
			return m, nil
		}
		m.traceBusy = true
		m.traceResult = events.TraceURLResult{
			URL:     raw,
			Profile: m.activeProfile,
			At:      time.Now(),
			Steps: []events.TraceURLStep{{
				Name:   "queued",
				Status: events.TraceStepPending,
				Detail: "waiting for backend trace",
			}},
		}
		select {
		case m.cmds <- events.CmdTraceURL{URL: raw}:
		default:
			m.traceBusy = false
			m.traceResult.Steps = []events.TraceURLStep{{
				Name:   "queued",
				Status: events.TraceStepError,
				Error:  "command queue is full",
			}}
		}
		return m, nil
	}
	var cmd tea.Cmd
	m.traceInput, cmd = m.traceInput.Update(msg)
	return m, cmd
}

// runTracePreset enqueues a TraceURL command for the given URL and updates
// the input/result state to mirror the shape of a manual Enter submission.
// Reuses the same TraceStepPending placeholder so the UI shows "running"
// immediately on key press; the orchestrator emits the real result later.
func (m model) runTracePreset(url string) (tea.Model, tea.Cmd) {
	m.traceInput.SetValue(url)
	m.traceBusy = true
	m.traceResult = events.TraceURLResult{
		URL:     url,
		Profile: m.activeProfile,
		At:      time.Now(),
		Steps: []events.TraceURLStep{{
			Name:   "queued",
			Status: events.TraceStepPending,
			Detail: "waiting for backend trace",
		}},
	}
	select {
	case m.cmds <- events.CmdTraceURL{URL: url}:
	default:
		m.traceBusy = false
		m.traceResult.Steps = []events.TraceURLStep{{
			Name:   "queued",
			Status: events.TraceStepError,
			Error:  "command queue is full",
		}}
	}
	return m, nil
}

func (m *model) applyEvent(e events.Event) {
	defer m.invalidateDerived()
	if e.Kind == events.ProfileSwitched && e.Profile != "" {
		m.switchProfile(e.Profile)
		m.endReloadLoader()
		return
	}
	if e.Kind == events.ConfigApplied {
		// B119: a snapshot produced outside the TUI (first-start init, or the
		// startup menu swapping the whole config file); it is ours to own from
		// here on.
		if e.Config != nil {
			m.cfg = e.Config
			m.profileClients = profileClientRowsFromConfig(m.cfg)
			// The clash client was built from the launch config; a different
			// config can point the Clash API elsewhere.
			m.SetClashClient(probe.NewClashClient(m.cfg))
		}
		if e.ConfigPath != "" {
			m.cfgPath = e.ConfigPath
		}
		m.reloadPending = false // the supervisor's config is ours now
		m.endReloadLoader()
		return
	}
	if e.Kind == events.ConfigChecked {
		m.configFindings = e.Findings
		return
	}
	if e.Kind == events.ProbeChecked {
		m.probeFindings = e.ProbeFindings
		m.probeAt = e.At
		return
	}
	if e.Kind == events.EgressChecked {
		m.egress = e.Egress
		return
	}
	if e.Kind == events.DirectEgressChecked {
		m.directEgress = e.DirectEgress
		return
	}
	if e.Kind == events.ProxyHandshakeChecked {
		m.handshakeMismatches = e.HandshakeMismatches
		m.handshakeMismatchAt = e.At
		return
	}
	if e.Kind == events.EgressFailureChecked {
		m.egressFailures = e.EgressFailures
		m.egressFailureAt = e.At
		return
	}
	if e.Kind == events.UnderlayResourceChecked {
		m.underlayResources = e.UnderlayResources
		m.underlayResourcesAt = e.At
		return
	}
	if e.Kind == events.TunnelDataChecked {
		m.applyTunnelData(e.TunnelData)
		return
	}
	if e.Kind == events.TraceURLChecked {
		m.traceResult = e.TraceURL
		m.traceBusy = false
		return
	}
	if e.Kind == events.RuntimeAlert {
		if m.alertSettled(e) {
			return
		}
		m.noteRuntimeStabilization(e.RuntimeAlert, e.At)
		m.addRuntimeAlert(e.RuntimeAlert)
		return
	}
	if e.Client == "" {
		m.state = e.Kind
		switch e.Kind {
		case events.Running:
			m.pid = e.PID
			m.startedAt = e.At
			m.startupPhase = loaderPhaseRunning
			m.configErrMsg = ""
			m.configErrCategory = ""
			m.configErrDetail = nil
			m.setConfigErrorStartupAlert("")
			m.dropRuntimeAlerts(alertEndsWithSingBox)
		case events.Starting, events.Restarting:
			m.startupPhase = loaderPhaseStartup
			m.dropRuntimeAlerts(alertEndsWithSingBox)
		case events.Exited, events.Frozen, events.ConfigError, events.Shutdown:
			m.pid = 0
			m.startedAt = time.Time{}
			// On a config error during startup, keep the loader phase so the
			// alert renders on the loading screen until the user fixes the
			// config. Other terminal states still transition to the dashboard.
			configErrDuringStartup := e.Kind == events.ConfigError &&
				(m.startupPhase == loaderPhaseStartup || m.startupPhase == loaderPhaseFirstStartInit)
			if !configErrDuringStartup {
				m.startupPhase = loaderPhaseRunning
			}
			if e.Kind == events.ConfigError {
				m.configErrMsg = e.ConfigErrMsg
				m.configErrCategory = e.ConfigErrCategory
				m.configErrDetail = e.ConfigErrDetail
				// Only push the alert into the loader strip when the loader is
				// actually showing — on the dashboard, ownerAttentionItems
				// already surfaces the same ConfigError with the right scoring
				// and a wizard-targeted alias.
				if configErrDuringStartup {
					m.setConfigErrorStartupAlert(e.ConfigErrMsg)
				}
			}
		}
		if e.Attempt > 0 {
			m.attempt = e.Attempt
		}
		m.spinnerActive = m.shouldAnimateStack()
		return
	}
	if e.Client != "" {
		m.noteClientStabilization(e)
	}
	if e.Kind == events.Running {
		m.dropRuntimeAlerts(func(f events.ConfigFinding) bool {
			return strings.EqualFold(strings.TrimSpace(f.Client), e.Client) && alertEndsWithClientStart(f)
		})
	}
	m.clientState[e.Client] = clientState{kind: e.Kind, at: e.At}
	m.spinnerActive = m.shouldAnimateStack()
}

// endReloadLoader takes down the loading screen a reload request put up, once the
// supervisor has answered. A rejected or unchanged reload does not touch sing-box,
// so no Running event follows to do it; a start still under way keeps the screen.
func (m *model) endReloadLoader() {
	if m.startupPhase == loaderPhaseStartup && m.state != events.Starting && m.state != events.Restarting {
		m.startupPhase = loaderPhaseRunning
	}
}

// configErrorStartupAlertTitle is the stable Title used to identify the
// sing-box config-error banner inside model.startupAlerts. Used as a key so
// setConfigErrorStartupAlert can update or remove the entry without
// duplicating it.
const configErrorStartupAlertTitle = "sing-box config error"

// lastProgressMsg returns the most recent log line worth showing as a single-
// line live progress indicator on the loader screen. Debug-level entries and
// blank messages are skipped; the loader sanitizes control chars at render
// time. Returns "" when no qualifying entry exists.
func (m *model) lastProgressMsg() string {
	for i := len(m.logs) - 1; i >= 0; i-- {
		e := m.logs[i]
		if e.Level < events.LvlInfo {
			continue
		}
		if strings.TrimSpace(e.Msg) == "" {
			continue
		}
		return e.Msg
	}
	return ""
}

// setConfigErrorStartupAlert updates the dedicated sing-box config-error entry
// in m.startupAlerts. Empty msg removes the entry; a non-empty msg replaces
// any existing config-error entry with a fresh banner. The banner renders on
// both the loader screen (during startup) and the dashboard alert strip.
func (m *model) setConfigErrorStartupAlert(msg string) {
	out := m.startupAlerts[:0]
	for _, a := range m.startupAlerts {
		if a.Title != configErrorStartupAlertTitle {
			out = append(out, a)
		}
	}
	m.startupAlerts = out
	msg = strings.TrimSpace(msg)
	if msg == "" {
		return
	}
	lines := strings.Split(msg, "\n")
	cleaned := make([]string, 0, len(lines))
	for _, ln := range lines {
		if ln = strings.TrimSpace(ln); ln != "" {
			cleaned = append(cleaned, ln)
		}
	}
	if len(cleaned) == 0 {
		return
	}
	m.startupAlerts = append(m.startupAlerts, StartupAlert{
		Title: configErrorStartupAlertTitle,
		Lines: cleaned,
		Error: true,
	})
}

func (m *model) addRuntimeAlert(f events.ConfigFinding) {
	if f.Level < cfgLevelWarn {
		m.clearRuntimeAlert(f)
		return
	}
	if f.Field == "" && f.Message == "" && f.Suggestion == "" {
		return
	}
	if runtimeAlertIsProxyDown(f) && f.Client != "" {
		if st, ok := m.clientState[f.Client]; ok && stateIsHealthy(st.kind) {
			return
		}
	}
	for i, existing := range m.runtimeAlerts {
		if runtimeAlertKey(existing) == runtimeAlertKey(f) {
			m.runtimeAlerts[i] = f
			return
		}
	}
	m.runtimeAlerts = append(m.runtimeAlerts, f)
}

func (m *model) noteRuntimeStabilization(f events.ConfigFinding, at time.Time) {
	if !runtimeFindingTriggersStabilization(f) {
		return
	}
	if at.IsZero() {
		at = time.Now()
	}
	reason := "runtime"
	if f.Client != "" {
		reason = f.Client
	} else if strings.TrimSpace(f.Field) != "" {
		reason = strings.TrimSpace(f.Field)
	}
	m.markStabilizing(at, reason)
}

func (m *model) noteClientStabilization(e events.Event) {
	if !m.clientIsProxy(e.Client) {
		return
	}
	switch e.Kind {
	case events.Running, events.Exited, events.ClientUnavailable, events.Restarting:
		at := e.At
		if at.IsZero() {
			at = time.Now()
		}
		m.markStabilizing(at, e.Client)
	}
}

func (m *model) markStabilizing(at time.Time, reason string) {
	until := at.Add(stabilizationWindow)
	if until.After(m.stabilizingUntil) {
		m.stabilizingUntil = until
	}
	reason = strings.TrimSpace(reason)
	if reason != "" {
		m.stabilizingReason = reason
	}
}

func (m model) clientIsProxy(name string) bool {
	for _, c := range m.clients {
		if c.Name == name {
			return c.Type == config.TypeProxy
		}
	}
	return false
}

func (m *model) clearRuntimeAlert(f events.ConfigFinding) {
	if len(m.runtimeAlerts) == 0 {
		return
	}
	if runtimeAlertIsLegacyOwnershipClear(f) {
		next := m.runtimeAlerts[:0]
		for _, alert := range m.runtimeAlerts {
			if runtimeAlertIsOwnershipClearTarget(alert) {
				continue
			}
			next = append(next, alert)
		}
		m.runtimeAlerts = next
		return
	}
	key := runtimeAlertKey(f)
	if key == "" {
		return
	}
	// A clear that names the Field but no Client removes every alert on that
	// Field. The Field is the finding's identity; the Client only says whose
	// card it belongs on. Requiring the producer to repeat the Client made a
	// clear with Client "" match nothing, and the finding outlived its cause
	// (2026-09-27: a leakwatch evict finding sat here for 14 hours after the
	// socket was gone).
	field := strings.ToLower(strings.TrimSpace(f.Field))
	byField := field != "" && strings.TrimSpace(f.Client) == ""
	next := m.runtimeAlerts[:0]
	for _, alert := range m.runtimeAlerts {
		if runtimeAlertKey(alert) == key {
			continue
		}
		if byField && strings.ToLower(strings.TrimSpace(alert.Field)) == field {
			continue
		}
		next = append(next, alert)
	}
	m.runtimeAlerts = next
}

func runtimeAlertKey(f events.ConfigFinding) string {
	field := strings.ToLower(strings.TrimSpace(f.Field))
	client := strings.ToLower(strings.TrimSpace(f.Client))
	if field == "" && client == "" {
		return ""
	}
	return field + "\x00" + client
}

func runtimeAlertIsLegacyOwnershipClear(f events.ConfigFinding) bool {
	return strings.EqualFold(strings.TrimSpace(f.Field), "runtime.ownership")
}

func runtimeAlertIsOwnershipClearTarget(f events.ConfigFinding) bool {
	field := strings.ToLower(strings.TrimSpace(f.Field))
	return field == "routes.default" || field == "dns.owner" || field == "runtime.ownership"
}

func (m model) shouldAnimateStack() bool {
	if m.exiting || m.isLoading() {
		return true
	}
	if m.firstStart != nil && m.systemScanBusy {
		return true
	}
	if m.state == events.Starting || m.state == events.Restarting || m.state == events.Frozen {
		return true
	}
	for _, st := range m.clientState {
		if st.kind == events.Starting || st.kind == events.Restarting || st.kind == events.Frozen {
			return true
		}
	}
	return false
}

func (m model) isLoading() bool {
	return m.startupPhase != loaderPhaseRunning
}

func (m model) stabilizationLabel(now time.Time) (string, bool) {
	if m.stabilizingUntil.IsZero() || !now.Before(m.stabilizingUntil) {
		return "", false
	}
	remaining := m.stabilizingUntil.Sub(now)
	seconds := int((remaining + time.Second - time.Nanosecond) / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	return fmt.Sprintf("stabilizing %ds", seconds), true
}

func (m *model) switchProfile(name string) {
	rows, ok := m.profileClients[name]
	if !ok {
		return
	}
	defer m.invalidateDerived()
	left := make(map[string]bool, len(m.clients))
	for _, r := range m.clients {
		left[strings.ToLower(r.Name)] = true
	}
	for _, r := range rows {
		delete(left, strings.ToLower(r.Name))
	}
	m.dropRuntimeAlerts(func(f events.ConfigFinding) bool { return left[strings.ToLower(strings.TrimSpace(f.Client))] })
	m.activeProfile = name
	m.clients = rows
	m.clientActionExpanded = false
	// Prune clientState entries for clients no longer in the active profile.
	keep := make(map[string]bool, len(rows))
	for _, r := range rows {
		keep[r.Name] = true
	}
	for k := range m.clientState {
		if !keep[k] {
			delete(m.clientState, k)
		}
	}
	if m.focusIdx >= m.stackItemCount() {
		m.focusIdx = 0
	}
}

func profileClientRowsFromConfig(cfg *config.Config) map[string][]ClientRow {
	out := make(map[string][]ClientRow, len(cfg.Profiles))
	for name, members := range cfg.Profiles {
		rows := make([]ClientRow, 0, len(members))
		for _, cname := range members {
			spec, ok := cfg.Clients[cname]
			if !ok {
				continue
			}
			rows = append(rows, ClientRow{
				Name:            cname,
				Hint:            spec.Hint,
				RunBy:           spec.RunBy,
				Type:            spec.Type,
				Kind:            spec.Kind,
				Color:           spec.Color,
				Path:            spec.Path,
				Args:            spec.Args,
				Adapter:         spec.Adapter,
				Port:            spec.Port,
				Stop:            spec.Stop,
				ShutdownTimeout: spec.ShutdownTimeout,
				CLI:             spec.CLI,
				ConnectArgs:     spec.ConnectArgs,
				DisconnectArgs:  spec.DisconnectArgs,
				Profile:         spec.Profile,
				AdapterWatcher:  spec.AdapterWatcher,
				WaitForUp:       spec.WaitForUp,
			})
		}
		out[name] = rows
	}
	return out
}

func (m model) stackItemCount() int {
	return len(m.clients) + 1
}

func (m model) focusedClient() (ClientRow, bool) {
	if m.focusIdx <= 0 {
		return ClientRow{}, false
	}
	idx := m.focusIdx - 1
	if idx < 0 || idx >= len(m.clients) {
		return ClientRow{}, false
	}
	return m.clients[idx], true
}

// restartTarget is the client [n] restarts. When the header chip asks for [n]
// (a failure-policy hold: "restart it [n]"), that chip's client wins over the
// focused card: the chip is what the user was told to act on, and the default
// focus is the sing-box card, where [n] used to do nothing (2026-10-27).
// Otherwise it is the focused client card.
func (m model) restartTarget() (string, bool) {
	if item, ok := m.primaryAttention(); ok && strings.Contains(item.alias, "[n]") {
		if _, ok := m.clientCardIndex(item.navClient); ok {
			return item.navClient, true
		}
	}
	if c, ok := m.focusedClient(); ok {
		return c.Name, true
	}
	return "", false
}

// flashFn is the taskbar-flash call; package-level var so tests can swap it
// for a counter without poking at Win32.
var flashFn = flashAttention

func (m *model) flashOnEdge() {
	empty := len(m.actionsNeeded()) == 0
	if m.actionsEmpty && !empty {
		flashFn()
	}
	m.actionsEmpty = empty
}

func (m *model) appendLog(e events.LogEntry) {
	m.appendLogs([]events.LogEntry{e})
}

func (m *model) appendLogs(entries []events.LogEntry) {
	if len(entries) == 0 {
		return
	}
	m.ensureRuntimeState()
	for _, e := range entries {
		m.appendLogEntry(e)
	}
	m.rebuildLogView()
	m.logView.GotoBottom()
	m.invalidateFrame()
}

func (m *model) appendLogEntry(e events.LogEntry) {
	cacheOK := m.logRenderCacheValid(logViewportWidth(m.width))
	if len(m.logs) >= logRingCap {
		copy(m.logs, m.logs[1:])
		m.logs = m.logs[:logRingCap-1]
		if cacheOK {
			copy(m.logRendered, m.logRendered[1:])
			m.logRendered = m.logRendered[:len(m.logs)]
		}
	}
	m.logs = append(m.logs, e)
	if cacheOK {
		line := ""
		if logShownOnScreen(e) {
			line = renderLogLine(e, m.logRenderedWidth)
		}
		m.logRendered = append(m.logRendered, line)
	}
}

func (m *model) clearLogs() {
	m.ensureRuntimeState()
	m.logs = m.logs[:0]
	m.logRendered = m.logRendered[:0]
	m.rebuildLogView()
	m.logView.GotoTop()
	m.invalidateFrame()
}

// logRenderCacheValid reports whether logRendered still mirrors logs at width w.
func (m *model) logRenderCacheValid(w int) bool {
	return m.logRenderedWidth == w && len(m.logRendered) == len(m.logs)
}

// rebuildLogView hands the rendered log lines to the viewport. Must be called
// after every append and on resize so the viewport's YOffset arithmetic stays
// consistent with the actual number of lines. Lines are rendered once, on
// append (appendLogEntry); only a width change or a stale cache re-renders the
// whole ring here.
func (m *model) rebuildLogView() {
	w := logViewportWidth(m.width)
	m.logView.SetWidth(w)
	if !m.logRenderCacheValid(w) {
		rendered := make([]string, len(m.logs))
		for i, e := range m.logs {
			if logShownOnScreen(e) {
				rendered[i] = renderLogLine(e, w)
			}
		}
		m.logRendered, m.logRenderedWidth = rendered, w
	}
	var lines []string
	for i, line := range m.logRendered {
		if logShownOnScreen(m.logs[i]) {
			lines = append(lines, line)
		}
	}
	// The viewport keeps (and may rewrite) the slice it is given, so it gets a
	// fresh one, never the cache itself.
	m.logView.SetContentLines(lines)
}

// logShownOnScreen filters the on-screen log panel. WARN/ERROR from any source
// always pass. Below WARN we drop two noise classes that still live in m.logs
// and watchdog.log but are not rendered in the TUI:
//   - UI self-narration (discovery refresh, runtime auto-add notices, etc.).
//   - All supervisor lines. The in-process guards (nrptguard / proxyguard /
//     dnscleanup / wintunguard / singleton) and lifecycle INFO all forward as
//     SrcSupervisor; their periodic heartbeats (e.g. nrptguard "already
//     present — no-op" every 30s) drowned the panel. Hidden by request
//     2026-06-20. The boot-screen progress line is unaffected — lastProgressMsg
//     reads m.logs directly, not through this filter.
func logShownOnScreen(e events.LogEntry) bool {
	if e.Level >= events.LvlWarn {
		return true
	}
	return e.Source != events.SrcUI && e.Source != events.SrcSupervisor
}

func logViewportWidth(width int) int {
	// Keep one guard column inside the log body. Some Windows terminals wrap
	// when the last visible cell is filled, which makes log rows spill into a
	// fake second table row.
	w := width - 5 // boxed() adds 2 chars of border + 1 space each side
	if width < 60 {
		w = width - 1
	}
	if w < 10 {
		w = 10
	}
	return w
}

// ---- rendering ----

func (m model) View() tea.View {
	m.ensureRuntimeState()
	start := time.Now()
	frame := m.cachedFrame()
	m.perf.finishRender(time.Since(start), time.Now())
	v := tea.NewView(frame)
	v.AltScreen = true
	// Leave mouse reporting off: the terminal owns selection/copy, including
	// rectangular selection in terminals that support it.
	v.MouseMode = tea.MouseModeNone
	v.ReportFocus = true
	v.WindowTitle = m.windowTitle()
	return v
}

// windowTitle is what we push into the terminal's title bar. Includes the
// active profile so a user with the window minimised / stacked behind other
// tabs can still tell at a glance which profile is loaded.
func (m model) windowTitle() string {
	return windowTitleText
}

// renderString returns the plain rendered string for the current dashboard
// state. Split out from View() so unit tests can assert against the rendered
// frame without reaching into the tea.View struct.
func (m model) renderString() (out string) {
	defer func() {
		out = terminalSafeGlyphs(out)
	}()
	m.ensureRuntimeState()
	// Derived caches are frame-local: they collapse repeated computations
	// within one render pass without risking stale data when tests or preview
	// tools mutate model fields directly between renderString calls.
	m.derived = &derivedCache{}
	w := m.width
	if w <= 0 {
		w = defaultWidth
	}
	if m.exiting {
		return renderLoaderScreenWithProgress(w, m.height, loaderPhaseShutdown, m.singboxSpinner.View(), m.activeProfile, nil, m.lastProgressMsg())
	}
	if m.wizard != nil {
		return m.wizard.RenderString()
	}
	if m.routingMaster != nil {
		return m.routingMaster.RenderString()
	}
	if m.splitTunnel != nil {
		m.splitTunnel.width = w
		m.splitTunnel.height = m.height
		return m.splitTunnel.RenderString()
	}
	if m.configPicker != nil {
		return m.configPicker.renderString(w, m.height, m.startupAlerts, time.Now())
	}
	if m.firstStart != nil {
		m.firstStart.setRows(m.systemClients, m.systemScanBusy)
		return m.firstStart.renderString(w, m.height, m.startupAlerts, m.singboxSpinner.View())
	}
	if m.isLoading() {
		return renderLoaderScreenWithProgress(w, m.height, m.startupPhase, m.singboxSpinner.View(), m.activeProfile, m.startupAlerts, m.lastProgressMsg())
	}
	header := m.renderHeader(w)
	tabs := m.renderTabBar(w)

	if m.popup != nil {
		body := lipgloss.JoinVertical(lipgloss.Left,
			header,
			tabs,
			m.renderPopupCentered(w),
		)
		return renderFrameWithFooter(body, m.renderCommandLegend(w), w, m.height)
	}

	parts := []string{header, tabs, m.renderDashboardTabHint(w)}
	if m.perfVisible() {
		parts = append(parts, m.renderPerfPanel(w))
	}
	return renderScrollableFrame(lipgloss.JoinVertical(lipgloss.Left, parts...), m.renderActiveTab(w), m.renderCommandLegend(w), w, m.height, m.bodyScroll)
}

func (m model) renderActiveTab(w int) string {
	switch m.activeTab {
	case tabRouting:
		return m.renderDiagnoseTab(w)
	case tabConflicts:
		return m.renderEditRoutesTab(w)
	case tabControl:
		return m.renderControlTab(w)
	case tabConnections:
		return m.renderConnectionsTab(w)
	case tabLenses:
		return m.renderLensesTab(w)
	case tabSysProxy:
		return m.renderSysProxyTab(w)
	default:
		return m.renderDashboardTab(w)
	}
}

func renderScrollableFrame(chrome, body, footer string, width, height, offset int) string {
	if height <= 0 {
		return renderFrameWithFooter(lipgloss.JoinVertical(lipgloss.Left, chrome, body), footer, width, height)
	}
	available := height - lipgloss.Height(chrome) - lipgloss.Height(footer)
	if available <= 0 {
		return renderFrameWithFooter(chrome, footer, width, height)
	}
	lines := strings.Split(body, "\n")
	start := clampInt(offset, 0, maxInt(0, len(lines)-available))
	end := minInt(len(lines), start+available)
	visible := strings.Join(lines[start:end], "\n")
	return renderFrameWithFooter(lipgloss.JoinVertical(lipgloss.Left, chrome, visible), footer, width, height)
}

func clampInt(value, low, high int) int {
	if value < low {
		return low
	}
	if value > high {
		return high
	}
	return value
}

func (m *model) scrollBody(delta int) {
	w, h := m.width, m.height
	if w <= 0 {
		w = defaultWidth
	}
	if h <= 0 {
		h = defaultHeight
	}
	chromeLines := 3
	if m.perfVisible() {
		chromeLines += lipgloss.Height(m.renderPerfPanel(w))
	}
	page := maxInt(1, h-chromeLines-lipgloss.Height(m.renderCommandLegend(w)))
	maxScroll := maxInt(0, lipgloss.Height(m.renderActiveTab(w))-page)
	m.bodyScroll = clampInt(m.bodyScroll+delta, 0, maxScroll)
}

func (m *model) scrollHelp(delta int) {
	if m.popup == nil || !m.popup.isHelp() {
		return
	}
	h := m.height
	if h <= 0 {
		h = defaultHeight
	}
	page := maxInt(1, h-2-lipgloss.Height(m.renderCommandLegend(m.width))-5)
	lines := strings.Split(strings.TrimRight(m.popup.body, "\n"), "\n")
	m.popup.scroll = clampInt(m.popup.scroll+delta, 0, maxInt(0, len(lines)-page))
}

func (m model) renderHeader(width int) string {
	title := lipgloss.NewStyle().Bold(true).Foreground(colOK).Render(" " + appTitle + " ")
	if v := buildinfo.String(); v != "" {
		// Render compact version ("vX.Y") next to the product name. The build
		// number lives in Label() rendered alongside — they used to overlap
		// (String returned "v0.1 build 147" while Label returned "build #147")
		// and the user saw a duplicated build number.
		title += buildMetaStyle.Render(v + " ")
	}
	profile := ""
	if m.activeProfile != "" {
		profile = dimStyle.Render("Clients ") + lipgloss.NewStyle().Foreground(colOK).Render(m.activeProfile)
	}
	// The client profile alone does not say which ROUTING is in force: routing
	// lives in the config file, not in the profile, so two configs
	// (home and travel) look identical in the header while sending corp traffic to
	// different exits. Name the config next to the profile. Dropped on narrow
	// terminals, where the header already sheds the build label and bandwidth.
	if alias := m.configAlias(); alias != "" && width >= 72 {
		if profile != "" {
			profile += dimStyle.Render(" | ")
		}
		profile += dimStyle.Render("Routing ") + lipgloss.NewStyle().Foreground(colOK).Render(alias)
	}
	left := m.renderHeaderLeft(width, title, profile)
	right := m.renderHeaderRight(width, lipgloss.Width(left), lipgloss.Width(profile))
	// Width-aware spacing: [left] .... [profile centered] .... [right]
	leftW := lipgloss.Width(left)
	midW := lipgloss.Width(profile)
	rightW := lipgloss.Width(right)
	gap := width - leftW - midW - rightW
	if gap < 2 {
		return left + "  " + profile + "  " + right
	}
	padL := gap / 2
	padR := gap - padL
	return left + strings.Repeat(" ", padL) + profile + strings.Repeat(" ", padR) + right
}

// configAlias names the config FILE this run is driving, in the same words the
// startup menu uses: config.yaml -> "home", config.ru-exit.yaml -> "ru-exit".
// Empty when the path is unknown (headless preview, tests).
func (m model) configAlias() string {
	if m.cfgPath == "" {
		return ""
	}
	return configset.DefaultAlias(m.cfgPath)
}

func (m model) renderHeaderLeft(width int, title, profile string) string {
	if m.buildLabel == "" {
		return m.appendHeaderBandwidth(title, width, profile)
	}
	meta := buildMetaStyle.Render(" " + m.buildLabel + " ")
	candidate := title + meta
	right := m.renderHeaderRight(width, lipgloss.Width(candidate), lipgloss.Width(profile))
	if width-lipgloss.Width(candidate)-lipgloss.Width(profile)-lipgloss.Width(right) < 2 {
		return title
	}
	return m.appendHeaderBandwidth(candidate, width, profile)
}

// appendHeaderBandwidth attaches the bandwidth indicator to the candidate
// header-left string when there is room for it after the right-aligned
// attention text and clock. Bandwidth is purely informational so we drop it
// silently on tight terminals — the candidate string is returned unchanged.
func (m model) appendHeaderBandwidth(candidate string, width int, profile string) string {
	bandwidth := m.headerBandwidth()
	if bandwidth == "" {
		return candidate
	}
	rendered := buildMetaStyle.Render(bandwidth)
	right := m.renderHeaderRight(width, lipgloss.Width(candidate)+lipgloss.Width(rendered), lipgloss.Width(profile))
	if width-lipgloss.Width(candidate)-lipgloss.Width(rendered)-lipgloss.Width(profile)-lipgloss.Width(right) < 2 {
		return candidate
	}
	return candidate + rendered
}

func (m model) renderHeaderRight(width, leftW, midW int) string {
	clock := dimStyle.Render(time.Now().Format("15:04:05"))
	attention, attentionLevel := m.headerAttentionText()
	if attention == "" {
		return clock
	}
	clockW := lipgloss.Width(clock)
	maxAttentionW := width - leftW - midW - clockW - 8
	if maxAttentionW < 10 {
		return clock
	}
	if lipgloss.Width(attention) > maxAttentionW {
		attention = truncateTail(attention, maxAttentionW)
	}
	style := lvlWarnStyle
	if attentionLevel >= cfgLevelError {
		style = lvlErrStyle
	} else if attentionLevel < cfgLevelWarn {
		style = stStyleOK
	}
	return style.Render(attention) + "  " + clock
}

func (m model) headerAttentionText() (string, events.Severity) {
	if item, ok := m.primaryAttention(); ok {
		return item.alias, item.level
	}
	if shouldUseASCIIGlyphs() {
		return "For better UI Install Windows Terminal", cfgLevelWarn
	}
	return "", cfgLevelInfo
}

// singboxDotLabel returns the styled dot glyph + state label for the sing-box
// status row. When the spinner is active (Starting / Restarting), the dot is
// replaced with the spinner's current frame so the user sees motion during
// the 0.5–3 s that TUN allocation + outbound bootstrap take. Single source of
// truth for both renderStatus (plain) and renderStatusBox (boxed).
func (m model) singboxDotLabel() (string, string) {
	var dot, label string
	switch m.state {
	case events.Running:
		dot, label = stStyleOK.Render("●"), stStyleOK.Render("running")
	case events.Starting, events.Restarting:
		if m.spinnerActive {
			dot = m.singboxSpinner.View()
		} else {
			dot = stStyleWarn.Render("●")
		}
		label = stStyleWarn.Render(m.state.String())
	case events.Frozen:
		if m.spinnerActive {
			dot = lvlErrStyle.Render(m.singboxSpinner.View())
		} else {
			dot = stStyleErr.Render("●")
		}
		label = stStyleErr.Render(m.state.String())
	case events.Exited:
		dot, label = stStyleErr.Render("●"), stStyleErr.Render(m.state.String())
	default:
		dot, label = dimStyle.Render("●"), dimStyle.Render(m.state.String())
	}
	return dot, label
}

// renderStatus — plain one-liner (no border) kept as a test-visible helper
// that feeds renderStatusBox. The colour/label logic is authoritative here.
func (m model) renderStatus() string {
	dot, label := m.singboxDotLabel()
	uptime := "—"
	if !m.startedAt.IsZero() {
		uptime = formatDuration(time.Since(m.startedAt))
	}
	pid := "—"
	if m.pid != 0 {
		pid = fmt.Sprintf("%d", m.pid)
	}
	profile := ""
	if m.activeProfile != "" {
		profile = fmt.Sprintf("   Profile: %s", m.activeProfile)
	}
	stabilizing := ""
	if label, ok := m.stabilizationLabel(time.Now()); ok {
		stabilizing = "   " + label
	}
	return fmt.Sprintf("%s %s   PID %s   Uptime %s   Restarts %d/%d%s",
		dot, label, pid, uptime, m.attempt, m.maxRestarts, profile+stabilizing)
}

func (m model) renderClientsTab(width int) string {
	parts := []string{m.renderDashboardStatusTable(width), m.renderStackCards(width)}
	if len(m.clients) == 0 {
		parts = append(parts, m.renderNoClientsHint(width))
	}
	parts = append(parts, m.renderFocusedStackDetail(width))
	return m.renderTabWithLogs(width, parts)
}

// renderClients — plain, non-boxed multi-line list. Test-friendly helper
// mirroring the body of renderClientsBox.
func (m model) renderClients() string {
	var b strings.Builder
	for _, c := range m.clients {
		st := m.clientState[c.Name].kind
		dot, label := clientStateStyle(st)
		descr := fmt.Sprintf("%s/%s", c.RunBy, c.Type)
		source := clientSourceStr(c)
		b.WriteString(fmt.Sprintf("  %s %s   %-16s %-14s %s\n",
			dot, label, clientNameStyle(c.Color).Render(c.Name), descr, source))
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m model) renderStatusBox(width int) string {
	dot, label := m.singboxDotLabel()
	uptime := "—"
	if !m.startedAt.IsZero() {
		uptime = formatDuration(time.Since(m.startedAt))
	}
	pid := "—"
	if m.pid != 0 {
		pid = fmt.Sprintf("%d", m.pid)
	}
	body := fmt.Sprintf("%s %s   PID %s   Uptime %s   Restarts %d/%d",
		dot, label, pid, uptime, m.attempt, m.maxRestarts)
	color := borderDim
	if m.state == events.Frozen {
		color = borderErr
	} else if m.state == events.Running {
		color = borderOK
	}
	if width < 60 {
		return body
	}
	return boxed(" sing-box ", body, color, width)
}

func (m model) renderDashboardStatusTable(width int) string {
	uptime := "—"
	if !m.startedAt.IsZero() {
		uptime = formatDuration(time.Since(m.startedAt))
	}
	pid := "—"
	if m.pid != 0 {
		pid = fmt.Sprintf("%d", m.pid)
	}
	_, singboxLabel := m.singboxDotLabel()
	profile := m.activeProfile
	if profile == "" {
		profile = "—"
	}
	routing := m.routingRuntimeSummary()
	routingLabel := routing.label
	if label, ok := m.stabilizationLabel(time.Now()); ok {
		routingLabel = lvlWarnStyle.Render(label)
	}
	cols := []statusColumn{
		{title: "PROFILE", value: stStyleOK.Render(profile), width: 16},
		{title: "ROUTING", value: routingLabel, width: 16},
		{title: "SING-BOX", value: singboxLabel, width: 16},
		{title: "PID", value: dimStyle.Render(pid), width: 10},
		{title: "UPTIME", value: dimStyle.Render(uptime), width: 14},
		{title: "RESTARTS", value: dimStyle.Render(fmt.Sprintf("%d/%d", m.attempt, m.maxRestarts)), width: 14},
		{title: "CLIENTS", value: m.clientSummaryLabel(), width: 18},
		{title: "DOCTOR", value: m.doctorSummaryLabel(), width: 16},
	}
	// The 8-column strip needs ~127 cols; below that it truncates fields off
	// the right, so pack into stacked "TITLE value" lines instead.
	if width < 130 {
		return renderDashboardStatusStacked(cols, width, colStatusBg)
	}
	return renderDashboardStatusColumns(cols, width, colStatusBg)
}

type statusColumn struct {
	title string
	value string
	width int
}

// renderDashboardStatusStacked packs the status fields into as many "TITLE
// value" lines as the (narrow) width allows, so nothing is truncated off the
// right when the full 8-column strip won't fit. Same background as the strip.
func renderDashboardStatusStacked(cols []statusColumn, width int, bg color.Color) string {
	inner := maxInt(1, width-2)
	var lines []string
	var cur string
	for _, c := range cols {
		field := statusTitleStyle.Render(c.title) + " " + c.value
		candidate := field
		if cur != "" {
			candidate = cur + "   " + field
		}
		if cur != "" && lipgloss.Width(candidate) > inner {
			lines = append(lines, cur)
			cur = field
		} else {
			cur = candidate
		}
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	style := lipgloss.NewStyle().Width(width).Background(bg)
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		out = append(out, style.Render(padRight(" "+clampVisibleWidth(ln, inner), width)))
	}
	return lipgloss.JoinVertical(lipgloss.Left, out...)
}

func renderDashboardStatusColumns(cols []statusColumn, width int, bg color.Color) string {
	var header, values strings.Builder
	for i, col := range cols {
		if i > 0 {
			header.WriteString(" ")
			values.WriteString(" ")
		}
		header.WriteString(statusTitleStyle.Render(padRight(col.title, col.width)))
		values.WriteString(padRight(col.value, col.width))
	}
	style := lipgloss.NewStyle().Width(width).Background(bg)
	inner := maxInt(1, width-2)
	return lipgloss.JoinVertical(lipgloss.Left,
		style.Render(padRight(" "+clampVisibleWidth(header.String(), inner), width)),
		style.Render(padRight(" "+clampVisibleWidth(values.String(), inner), width)),
	)
}

func (m model) clientSummaryLabel() string {
	if len(m.clients) == 0 {
		return dimStyle.Render("0 configured")
	}
	bad := 0
	for _, c := range m.clients {
		if !stateIsHealthy(m.clientState[c.Name].kind) {
			bad++
		}
	}
	if bad == 0 {
		return stStyleOK.Render(fmt.Sprintf("%d ok", len(m.clients)))
	}
	return lvlWarnStyle.Render(fmt.Sprintf("%d need attention", bad))
}

func (m model) doctorSummaryLabel() string {
	findings := m.visibleFindings()
	if len(findings) == 0 {
		return stStyleOK.Render("ok")
	}
	for _, f := range findings {
		if f.Level >= 2 {
			return lvlErrStyle.Render(fmt.Sprintf("%d findings", len(findings)))
		}
	}
	return lvlWarnStyle.Render(fmt.Sprintf("%d warnings", len(findings)))
}

// renderNoClientsHint замещает Clients-блок, когда в активном профиле нет
// объявленных клиентов — типичный случай свежего config.yaml, где секции
// clients/profiles/default_profile ещё закомментированы. Подсказывает, где
// править файл и как открыть мастер настройки.
func (m model) renderNoClientsHint(width int) string {
	path := m.cfgPath
	if path == "" {
		path = "config.yaml"
	}
	line1 := i18n.Text("Клиенты не объявлены — sing-box пока единственный владелец маршрутизации.", "No clients configured. sing-box is the only routing owner.")
	line2 := fmt.Sprintf(i18n.Text("Отредактируй %s, [r] Routing Master для маршрутов или [w] Advanced Wizard.",
		"Edit %s, open Routing Master [r] to set up routes, or open Advanced Wizard [w]."), path)
	body := line1 + "\n" + dimStyle.Render(line2)
	if width < 60 {
		return body
	}
	return boxed(" No clients ", body, borderWarn, width)
}

func (m model) renderStackCards(width int) string {
	cardW := 24
	if width < 80 {
		cardW = maxInt(20, width)
	}
	gap := 1
	cards := make([]string, 0, len(m.clients)+1)
	cards = append(cards, m.renderSingBoxCard(cardW, m.focusIdx == 0))
	for i, c := range m.clients {
		cards = append(cards, m.renderClientCard(c, cardW, m.focusIdx == i+1))
	}
	perRow := maxInt(1, (width+gap)/(cardW+gap))
	if perRow < len(cards) {
		perRow = maxInt(1, (len(cards)+1)/2)
		rowW := perRow*cardW + (perRow-1)*gap
		if rowW > width {
			perRow = maxInt(1, (width+gap)/(cardW+gap))
		}
	}
	rows := make([]string, 0, (len(cards)+perRow-1)/perRow)
	for start := 0; start < len(cards); start += perRow {
		end := start + perRow
		if end > len(cards) {
			end = len(cards)
		}
		rows = append(rows, lipgloss.JoinHorizontal(lipgloss.Top, stackIntersperse(cards[start:end], strings.Repeat(" ", gap))...))
	}
	return lipgloss.JoinVertical(lipgloss.Left, rows...)
}

func (m model) stackCardsHeight(width int) int {
	count := len(m.clients) + 1
	if count <= 0 {
		return 0
	}
	cardW := 24
	if width < 80 {
		cardW = maxInt(20, width)
	}
	gap := 1
	perRow := maxInt(1, (width+gap)/(cardW+gap))
	if perRow < count {
		perRow = maxInt(1, (count+1)/2)
		rowW := perRow*cardW + (perRow-1)*gap
		if rowW > width {
			perRow = maxInt(1, (width+gap)/(cardW+gap))
		}
	}
	rows := (count + perRow - 1) / perRow
	return rows * 5
}

func (m model) renderSingBoxCard(width int, focused bool) string {
	_, label := m.singboxDotLabel()
	lines := []string{
		"  " + srcSingBoxStyle.Render("sing-box"),
		dimStyle.Render("  run   ") + label,
		dimStyle.Render("  watch ") + stStyleOK.Render("observed"),
	}
	return renderStackCard(lines, width, focused, m.singBoxBorderColor())
}

func (m model) renderClientCard(c ClientRow, width int, focused bool) string {
	label := m.clientRunLabel(m.clientState[c.Name].kind)
	third := dimStyle.Render("  watch ") + stStyleOK.Render(clientWatchShortLabel(c))
	if c.Type == "tunnel" {
		// "run up" is the adapter; this line is whether traffic crosses it.
		// The watch mode stays in the inspector.
		stat, ok := m.tunnelDataFor(c.Name)
		third = dimStyle.Render("  data  ") + tunnelDataCardValue(stat, ok)
	}
	lines := []string{
		"  " + clientNameStyle(c.Color).Render(truncateTail(c.Name, maxInt(1, width-6))),
		dimStyle.Render("  run   ") + label,
		third,
	}
	return renderStackCard(lines, width, focused, clientBorderColor(c.Color, c.Name))
}

func (m model) clientRunLabel(k events.Kind) string {
	switch k {
	case events.Starting, events.Restarting:
		return stStyleWarn.Render(m.singboxSpinner.View() + " " + k.String())
	case events.Frozen:
		return lvlErrStyle.Render(m.singboxSpinner.View() + " frozen")
	default:
		_, label := clientStateStyle(k)
		return label
	}
}

func renderStackCard(lines []string, width int, focused bool, border color.Color) string {
	bodyStyle := lipgloss.NewStyle().Background(colCardBg)
	if focused {
		bodyStyle = focusStyle
		for i := range lines {
			prefix := "  "
			if i == 0 {
				prefix = "> "
			}
			lines[i] = prefix + strings.TrimLeft(lines[i], " ")
		}
	}
	for i := range lines {
		lines[i] = bodyStyle.Render(padRight(lines[i], maxInt(1, width-4)))
	}
	return boxed("", strings.Join(lines, "\n"), border, width)
}

func (m model) singBoxBorderColor() color.Color {
	switch m.state {
	case events.Running:
		return borderOK
	case events.Starting, events.Restarting:
		return borderWarn
	case events.Frozen, events.Exited, events.ConfigError:
		return borderErr
	default:
		return borderDim
	}
}

func (m model) renderInspectorOps(width int) string {
	detail := m.renderFocusedStackDetail(width)
	side := m.renderInspectorSide(width)
	if side == "" || width < 110 {
		if side == "" {
			return detail
		}
		return lipgloss.JoinVertical(lipgloss.Left, detail, side)
	}
	leftW := (width * 56) / 100
	rightW := width - leftW - 2
	return renderTwoColumns(width, leftW,
		m.renderFocusedStackDetail(leftW),
		m.renderInspectorSide(rightW),
	)
}

func (m model) inspectorOpsHeight(width int) int {
	if m.focusIdx == 0 {
		detailH := m.singBoxInspectorLineCount() + 2
		return m.inspectorOpsHeightWithDetail(width, detailH)
	}
	detailH := 20
	if c, ok := m.focusedClient(); ok {
		detailH = m.clientInspectorLineCount(c) + 2
	}
	return m.inspectorOpsHeightWithDetail(width, detailH)
}

func (m model) inspectorOpsHeightWithDetail(width, detailH int) int {
	sideH := 0
	if len(m.clients) == 0 {
		sideH += 4
	}
	if findings := m.visibleFindings(); len(findings) > 0 {
		lines := len(findings)
		for _, f := range findings {
			if f.Suggestion != "" {
				lines++
			}
		}
		sideH += 3 + lines
	}
	if findings := m.visibleProbeFindings(); len(findings) > 0 {
		lines := len(findings)
		for _, f := range findings {
			if f.Suggestion != "" {
				lines++
			}
		}
		sideH += 3 + lines
	}
	if actions := m.actionsNeeded(); len(actions) > 0 {
		sideH += 3 + len(actions)
	} else if _, ok := m.nextStepAction(); ok {
		sideH += 4
	}
	if m.shouldRenderSystemClients() {
		sideH += 3 + m.systemClientsRenderedLines()
	}
	if width >= 110 && sideH > detailH {
		return sideH
	}
	if width < 110 {
		return detailH + sideH
	}
	return detailH
}

func (m model) renderInspectorSide(width int) string {
	parts := []string{}
	if len(m.clients) == 0 {
		parts = append(parts, m.renderNoClientsHint(width))
	}
	if findings := m.visibleFindings(); len(findings) > 0 {
		parts = append(parts, m.renderConfigChecksBox(findings, width))
	}
	if findings := m.visibleProbeFindings(); len(findings) > 0 {
		parts = append(parts, m.renderProbeChecksBox(findings, width))
	}
	if actions := m.actionsNeeded(); len(actions) > 0 {
		parts = append(parts, m.renderActionsBox(actions, width))
	} else if next, ok := m.nextStepAction(); ok {
		parts = append(parts, m.renderNextStepBox(next, width))
	}
	if m.shouldRenderSystemClients() {
		parts = append(parts, m.renderSystemClientsBox(width))
	}
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (m model) renderFocusedStackDetail(width int) string {
	if c, ok := m.focusedClient(); ok {
		return m.renderClientInspector(c, width)
	}
	return m.renderSingBoxInspector(width)
}

func (m model) renderSingBoxInspector(width int) string {
	_, label := m.singboxDotLabel()
	uptime := "—"
	if !m.startedAt.IsZero() {
		uptime = formatDuration(time.Since(m.startedAt))
	}
	pid := "—"
	if m.pid != 0 {
		pid = fmt.Sprintf("%d", m.pid)
	}
	lines := []string{
		dimStyle.Render("sing-box") + "  " + label,
		"",
		detailFieldLine("run", m.state.String(), 12),
		detailFieldLine("watch", "observed", 12),
		detailFieldLine("role", "routing owner", 12),
		detailFieldLine("source", "./sing-box/sing-box.exe", 12),
		"",
		headerStyle.Render(padRight("PID", 10) + padRight("UPTIME", 12) + "RESTARTS"),
		padRight(pid, 10) + padRight(uptime, 12) + fmt.Sprintf("%d/%d", m.attempt, m.maxRestarts),
		"",
		dimStyle.Render("[o] restart sing-box   [r]/[m] routing master   [d] doctor   [w] advanced"),
	}
	return boxed(" Client inspector ", strings.Join(lines, "\n"), borderDim, width)
}

const clientInspectorSignalWidth = 18

func (m model) renderClientInspector(c ClientRow, width int) string {
	lines, _ := m.clientInspectorBody(c, width)
	return boxed(" Client inspector ", strings.Join(lines, "\n"), borderDim, width)
}

func (m model) clientInspectorBody(c ClientRow, width int) (lines []string, actionEnd int) {
	st := m.clientState[c.Name]
	_, label := clientStateStyle(st.kind)
	lines = []string{
		clientNameStyle(c.Color).Render(c.Name) + "  " + label,
		"",
		detailFieldLine("run", st.kind.String(), 12),
		detailFieldLine("watch", clientWatchLabel(c), 12),
		detailFieldLine("run_by/type", fmt.Sprintf("%s/%s", c.RunBy, c.Type), 12),
		detailFieldLine("kind", clientKindLabel(c.Kind), 12),
		detailFieldLine("source", clientSourceStr(c), 12),
		detailFieldLine("owner", clientOwnerLabel(c), 12),
		detailFieldLine("wait_for_up", durationOrDash(c.WaitForUp), 12),
	}
	if c.Profile != "" {
		lines = append(lines, detailFieldLine("profile", c.Profile, 12))
	}
	if policy := clientStopPolicy(c); policy != "" {
		lines = append(lines, detailFieldLine("stop", policy, 12))
	}
	// Underlay core condition (proxy clients only): the counters the
	// port-liveness watchers cannot see. Shown at every level, not just when
	// alerting, so the user can watch the curve instead of waiting for a chip.
	if stat, ok := m.underlayStatFor(c.Name); ok {
		lines = append(lines, detailFieldLine("core", underlayInspectorValue(stat, m.underlayResourcesAt), 12))
	}
	// Tunnel data plane (tunnel-health): the layer above "run up".
	if c.Type == "tunnel" {
		stat, _ := m.tunnelDataFor(c.Name)
		lines = append(lines, detailFieldLine("data", truncateTail(tunnelDataInspectorValue(stat, time.Now()), maxInt(10, width-16)), 12))
	}
	action := m.clientInspectorAction(c)
	actionWidth := clientInspectorActionWidth(width)
	canExpand := m.dashboardDetail && ansi.StringWidth(action) > actionWidth
	actionHeading := headerStyle.Render(padRight("LAST SIGNAL", clientInspectorSignalWidth) + "NEXT ACTION")
	age := padRight(formatAge(st.at, time.Now()), clientInspectorSignalWidth)
	if canExpand {
		hint := i18n.Text("ещё", "more")
		if m.clientActionExpanded {
			hint = i18n.Text("свернуть", "less")
		}
		actionHeading += dimStyle.Render(" [space] " + hint)
	}
	lines = append(lines, "", actionHeading)
	if canExpand && m.clientActionExpanded {
		first, rest, hasContinuation := strings.Cut(ansi.Wrap(action, actionWidth, ""), "\n")
		lines = append(lines, age+first)
		if hasContinuation {
			second, _, hasMore := strings.Cut(rest, "\n")
			if hasMore {
				second = truncateTail(second+"...", actionWidth)
			}
			lines = append(lines, strings.Repeat(" ", clientInspectorSignalWidth)+second)
		}
	} else {
		lines = append(lines, age+truncateTail(action, actionWidth))
	}
	actionEnd = len(lines)
	lines = append(lines,
		"",
		dimStyle.Render("[n] restart selected client   [r]/[m] routing master   [d] doctor   [w] advanced"),
	)
	return lines, actionEnd
}

func (m model) clientInspectorAction(c ClientRow) string {
	action := strings.ReplaceAll(clientNextAction(c, m.clientState[c.Name].kind), "\r\n", "\n")
	action = strings.Map(func(r rune) rune {
		switch r {
		case '\r', '\n', '\t':
			return ' '
		default:
			return r
		}
	}, action)
	return strings.TrimSpace(action)
}

func clientInspectorActionWidth(width int) int {
	return maxInt(1, width-4-clientInspectorSignalWidth)
}

func (m *model) toggleClientInspectorAction() {
	c, ok := m.focusedClient()
	if !ok {
		return
	}
	if m.clientActionExpanded {
		m.clientActionExpanded = false
		return
	}
	width := m.width
	if width <= 0 {
		width = defaultWidth
	}
	if ansi.StringWidth(m.clientInspectorAction(c)) <= clientInspectorActionWidth(width) {
		return
	}
	m.clientActionExpanded = true

	// Keep the heading and continuation in view in a short terminal.
	page := m.height - m.dashboardChromeLines(width)
	if m.perfVisible() {
		page -= renderedLineCount(m.renderPerfPanel(width))
	}
	if page <= 0 {
		return
	}
	_, actionEnd := m.clientInspectorBody(c, width)
	actionEnd += renderedLineCount(m.renderDashboardStatusTable(width))
	if width > 6 {
		actionEnd++ // Inspector top border.
	}
	firstVisible := maxInt(0, actionEnd-page)
	heading := actionEnd - 3 // Heading and two action rows.
	m.bodyScroll = clampInt(m.bodyScroll, firstVisible, maxInt(firstVisible, heading))
}

func (m model) singBoxInspectorLineCount() int {
	return 12
}

func (m model) clientInspectorLineCount(c ClientRow) int {
	n := 15
	if _, ok := m.underlayStatFor(c.Name); ok {
		n++
	}
	if c.Type == "tunnel" {
		n++
	}
	if c.Profile != "" {
		n++
	}
	if clientStopPolicy(c) != "" {
		n++
	}
	return n
}

func detailFieldLine(name, value string, labelWidth int) string {
	if strings.TrimSpace(value) == "" {
		value = "—"
	}
	return dimStyle.Render(padRight(name, labelWidth)) + value
}

func clientKindLabel(kind string) string {
	if strings.TrimSpace(kind) == "" {
		return "generic"
	}
	return kind
}

func clientWatchShortLabel(c ClientRow) string {
	switch c.Type {
	case "tunnel":
		if c.AdapterWatcher {
			return "adapter-up"
		}
		return "adapter"
	case "proxy":
		return "port"
	default:
		return "observed"
	}
}

func clientWatchLabel(c ClientRow) string {
	switch c.Type {
	case "tunnel":
		if c.AdapterWatcher {
			return "adapter operational-up"
		}
		return "adapter presence"
	case "proxy":
		return "local port listening"
	default:
		return "adapter or local port"
	}
}

func clientOwnerLabel(c ClientRow) string {
	switch c.RunBy {
	case "user", "attach":
		return "user / native GUI"
	case "master", "launch":
		path := valueOrDash(c.Path)
		if len(c.Args) > 0 {
			return fmt.Sprintf("master: %s (+%d args)", path, len(c.Args))
		}
		return "master: " + path
	case "cli", "cli_control":
		cli := valueOrDash(c.CLI)
		return fmt.Sprintf("cli: %s (connect %d / disconnect %d args)", cli, len(c.ConnectArgs), len(c.DisconnectArgs))
	default:
		if c.RunBy != "" {
			return c.RunBy
		}
		return "—"
	}
}

func clientStopPolicy(c ClientRow) string {
	if c.RunBy != "master" && c.RunBy != "launch" {
		return ""
	}
	stop := c.Stop
	if stop == "" {
		stop = "ctrl_break"
	}
	timeout := "default timeout"
	if c.ShutdownTimeout > 0 {
		timeout = c.ShutdownTimeout.String()
	}
	return stop + " / " + timeout
}

func durationOrDash(d time.Duration) string {
	if d <= 0 {
		return "—"
	}
	return d.String()
}

func clientNextAction(c ClientRow, st events.Kind) string {
	if stateIsHealthy(st) {
		return "no action"
	}
	if c.Hint != "" {
		return config.DisplayClientHint(c.Hint)
	}
	return defaultHint(c)
}

func stackIntersperse(items []string, sep string) []string {
	if len(items) < 2 {
		return items
	}
	out := make([]string, 0, len(items)*2-1)
	for i, item := range items {
		if i > 0 {
			out = append(out, sep)
		}
		out = append(out, item)
	}
	return out
}

func (m model) renderClientsBox(width int) string {
	extraWide := width >= 100
	wide := width >= 80
	var b strings.Builder
	// Table header — extraWide adds a per-client TRAFFIC column with a
	// sparkline (last 60s of bytes/sec) plus the latest rate label. Uses
	// clash_api outbound aggregation when available (so the column shows
	// real per-client throughput, not just adapter-level traffic) and falls
	// back to per-adapter rates for tunnel clients with a known adapter
	// name. Empty for proxy clients with no clash_api signal.
	switch {
	case extraWide:
		b.WriteString(headerStyle.Render(
			padRight("STATE", 12) +
				padRight("NAME", 18) +
				padRight("RUN_BY/TYPE", 16) +
				padRight("SOURCE", 28) +
				padRight("AGE", 10) +
				"TRAFFIC"))
		b.WriteString("\n")
	case wide:
		b.WriteString(headerStyle.Render(
			padRight("STATE", 12) +
				padRight("NAME", 18) +
				padRight("RUN_BY/TYPE", 16) +
				padRight("SOURCE", 28) +
				"AGE"))
		b.WriteString("\n")
	default:
		b.WriteString(headerStyle.Render(
			padRight("STATE", 12) + padRight("NAME", 18) + "RUN_BY/TYPE"))
		b.WriteString("\n")
	}
	now := time.Now()
	for i, c := range m.clients {
		st := m.clientState[c.Name]
		dot, label := clientStateStyle(st.kind)
		stateCol := padRight(dot+" "+label, 12)
		nameCol := clientNameStyle(c.Color).Render(padRight(c.Name, 18))
		mt := fmt.Sprintf("%s/%s", c.RunBy, c.Type)
		mtCol := padRight(mt, 16)
		var row string
		switch {
		case extraWide:
			src := clientSourceStr(c)
			age := formatAge(st.at, now)
			traffic := m.clientTrafficSparkline(c, 8)
			if traffic == "" {
				traffic = "—"
			}
			row = stateCol + nameCol + mtCol +
				padRight(src, 28) +
				padRight(dimStyle.Render(age), 10) +
				dimStyle.Render(traffic)
		case wide:
			src := clientSourceStr(c)
			age := formatAge(st.at, now)
			row = stateCol + nameCol + mtCol + padRight(src, 28) + dimStyle.Render(age)
		default:
			row = stateCol + nameCol + mtCol
		}
		if i == m.focusIdx && m.popup == nil {
			row = focusStyle.Render(padRight(row, width-4))
		}
		b.WriteString(row + "\n")
	}
	title := fmt.Sprintf(" Clients — %s (%d) ", m.activeProfile, len(m.clients))
	if m.activeProfile == "" {
		title = fmt.Sprintf(" Clients (%d) ", len(m.clients))
	}
	body := strings.TrimRight(b.String(), "\n")
	if width < 60 {
		return body
	}
	return boxed(title, body, borderDim, width)
}

func clientStateStyle(k events.Kind) (string, string) {
	switch k {
	case events.Running:
		return stStyleOK.Render("●"), stStyleOK.Render("up")
	case events.Starting, events.Restarting:
		return stStyleWarn.Render("●"), stStyleWarn.Render(k.String())
	case events.Frozen:
		return stStyleErr.Render("●"), stStyleErr.Render("frozen")
	case events.Exited, events.ClientUnavailable:
		return stStyleErr.Render("●"), stStyleErr.Render("down")
	default:
		return dimStyle.Render("●"), dimStyle.Render("—")
	}
}

func clientSourceStr(c ClientRow) string {
	switch c.Type {
	case "tunnel":
		return "adapter: " + c.Adapter
	case "proxy":
		return fmt.Sprintf("port %d", c.Port)
	}
	return ""
}

func formatAge(at time.Time, now time.Time) string {
	if at.IsZero() {
		return "—"
	}
	d := now.Sub(at)
	if d < 0 {
		d = 0
	}
	if d < time.Minute {
		return fmt.Sprintf("%ds", int(d/time.Second))
	}
	if d < time.Hour {
		return fmt.Sprintf("%dm%02ds", int(d/time.Minute), int(d%time.Minute/time.Second))
	}
	return fmt.Sprintf("%dh%02dm", int(d/time.Hour), int(d%time.Hour/time.Minute))
}

func (m model) actionsNeeded() []actionLine {
	m.ensureRuntimeState()
	if m.derived.actionsOK {
		return append([]actionLine(nil), m.derived.actions...)
	}
	items := m.attentionQueue()
	out := make([]actionLine, 0, len(items))
	for _, item := range items {
		if item.level < cfgLevelWarn {
			continue
		}
		out = append(out, actionLine{
			name:   item.target,
			text:   item.text,
			frozen: item.state == events.Frozen,
			level:  item.level,
		})
	}
	m.derived.actions = append([]actionLine(nil), out...)
	m.derived.actionsOK = true
	return out
}

func (m model) nextStepAction() (actionLine, bool) {
	if item, ok := m.primaryAttention(); ok && item.level < cfgLevelWarn {
		return actionLine{name: item.target, text: item.text, level: item.level}, true
	}
	return actionLine{}, false
}

// actionableAttentionItems returns the warn+ slice of the attention queue in
// the same order as actionsNeeded(), but keeps the full attentionItem so the
// caller has the CTA alias and nav destination (the Dashboard Actions-needed
// list needs both for rendering and Enter navigation).
func (m model) actionableAttentionItems() []attentionItem {
	items := m.attentionQueue()
	out := make([]attentionItem, 0, len(items))
	for _, it := range items {
		if it.level < cfgLevelWarn {
			continue
		}
		out = append(out, it)
	}
	return out
}

type actionLine struct {
	name   string
	text   string
	frozen bool
	level  events.Severity
}

func stateIsHealthy(k events.Kind) bool {
	return k == events.Running || k == events.Starting
}

func defaultHint(c ClientRow) string {
	switch c.Type {
	case "tunnel":
		return fmt.Sprintf(i18n.Text("Запустите %s (адаптер %q не виден).", "Start %s (adapter %q was not detected)."), c.Name, c.Adapter)
	case "proxy":
		return fmt.Sprintf(i18n.Text("Запустите %s (порт %d не отвечает).", "Start %s (port %d is not responding)."), c.Name, c.Port)
	}
	return fmt.Sprintf(i18n.Text("Запустите %s — адаптер или порт недоступны.", "Start %s. Its adapter or port is unavailable."), c.Name)
}

func (m model) renderActionsBox(lines []actionLine, width int) string {
	hasFrozen := false
	for _, l := range lines {
		if l.frozen || l.level >= cfgLevelError {
			hasFrozen = true
			break
		}
	}
	color := borderWarn
	if hasFrozen {
		color = borderErr
	}
	var b strings.Builder
	for _, l := range lines {
		prefix := "! "
		style := lvlWarnStyle
		if l.frozen || l.level >= cfgLevelError {
			prefix = "✗ "
			style = lvlErrStyle
		}
		b.WriteString(style.Render(prefix+l.name+": "+l.text) + "\n")
	}
	body := strings.TrimRight(b.String(), "\n")
	if width < 60 {
		return "Actions needed\n" + body
	}
	return boxed(" Actions needed ", body, color, width)
}

func (m model) renderNextStepBox(line actionLine, width int) string {
	body := stStyleOK.Render("ok " + line.name + ": " + line.text)
	if width < 60 {
		return "Next step\n" + body
	}
	return boxed(" Next step ", body, borderOK, width)
}

func (m model) renderLogsBox(width int) string {
	return m.renderLogsBoxRows(width, m.logRowsAfter(width, nil))
}

func (m model) renderLogsBoxRows(width, rows int) string {
	n := rows
	if n < 3 {
		n = 3
	}

	vp := m.logView
	logWidth := logViewportWidth(width)
	vp.SetWidth(logWidth)
	vp.SetHeight(n)
	vp.FillHeight = true
	vp.SetContent(m.renderLogPaneContent(logWidth))

	body := m.renderLogHeader(width) + "\n" + vp.View()
	if width < 60 {
		return body
	}
	border := borderDim
	if m.activeTab == tabLenses && m.blockFocus == lensBlkLogs {
		border = colAccent // block-nav: logs is the active block
	}
	return boxed(m.logPanelTitle(), body, border, width)
}

func (m model) renderTabWithLogs(width int, parts []string) string {
	parts = append(parts, m.renderLogsBoxRows(width, m.logRowsAfter(width, parts)))
	return lipgloss.JoinVertical(lipgloss.Left, parts...)
}

func (m model) logRowsAfter(width int, parts []string) int {
	height := m.height
	if height <= 0 {
		height = defaultHeight
	}
	contentUsed := 0
	if len(parts) > 0 {
		contentUsed = renderedLineCount(lipgloss.JoinVertical(lipgloss.Left, parts...))
	}
	// Chrome is header + tab bar + active-tab hint + bottom command legend.
	// Logs add border top/bottom and the table header above the viewport, so
	// the viewport receives the rest.
	rows := height - m.dashboardChromeLines(width) - contentUsed - logsChromeLines
	if rows < 3 {
		rows = 3
	}
	return rows
}

const (
	logsChromeLines = 3
)

func (m model) dashboardChromeLines(width int) int {
	return 3 + renderedLineCount(m.renderCommandLegend(width))
}

func renderedLineCount(s string) int {
	if s == "" {
		return 0
	}
	return len(strings.Split(s, "\n"))
}

func (m model) renderLogPaneContent(width int) string {
	var b strings.Builder
	for _, e := range m.logs {
		if !logVisibleOnTab(m.activeTab, e) {
			continue
		}
		b.WriteString(renderLogLine(e, width) + "\n")
	}
	if b.Len() == 0 {
		return dimStyle.Render(m.emptyLogPanelText())
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m model) logPanelTitle() string {
	switch m.activeTab {
	case tabRouting:
		return " Diagnostics "
	case tabConflicts:
		return " Policy changes "
	case tabControl:
		return " Control actions "
	case tabConnections:
		return " Connections "
	case tabSysProxy:
		return " System proxy "
	default:
		return " Operations "
	}
}

func (m model) emptyLogPanelText() string {
	switch m.activeTab {
	case tabRouting:
		return "No diagnostic log entries yet"
	case tabConflicts:
		return "No policy log entries yet"
	case tabControl:
		return "No control log entries yet"
	case tabConnections:
		return "No connection log entries yet"
	case tabSysProxy:
		return "No system-proxy log entries yet"
	default:
		return "No operational log entries yet"
	}
}

func logVisibleOnTab(tab dashboardTab, e events.LogEntry) bool {
	if e.Level >= events.LvlWarn {
		return true
	}

	// Hide all supervisor INFO/Debug in every TUI pane. The in-process guards
	// (nrptguard / proxyguard / dnscleanup / wintunguard / singleton) and
	// lifecycle INFO all forward as SrcSupervisor, and their periodic
	// heartbeats (nrptguard "already present — no-op", etc.) drowned the panes.
	// WARN/ERROR from supervisor still pass via the short-circuit above; the
	// file keeps every line. Hidden by request 2026-06-20.
	if e.Source == events.SrcSupervisor {
		return false
	}

	switch tab {
	case tabRouting:
		return e.Source == events.SrcSingBox ||
			e.Source == events.SrcUI ||
			e.Client != ""
	case tabConflicts:
		return e.Source == events.SrcUI
	case tabControl:
		return e.Source == events.SrcUI
	case tabConnections:
		// Connections mirrors Routing visibility: live-traffic/policy
		// panels surfaced here benefit from sing-box / UI log noise and
		// any client-tagged entry.
		return e.Source == events.SrcSingBox ||
			e.Source == events.SrcUI ||
			e.Client != ""
	case tabSysProxy:
		// System proxy: action results and warnings are surfaced as SrcUI.
		return e.Source == events.SrcUI
	default:
		// Dashboard: hide both sing-box INFO (noisy connection lifecycle from
		// the engine) AND UI INFO (transient self-narration like tab switch
		// or focus change — not actionable from the dashboard). WARN/ERROR
		// from any source still pass — they short-circuit at the top of the
		// function before this switch is reached.
		return e.Source != events.SrcSingBox && e.Source != events.SrcUI
	}
}

func (m model) clientsTabFixedHeight(width int) int {
	fixed := 2 + m.dashboardChromeLines(width) // status table + header/tabs/tab hint/command legend
	fixed += m.stackCardsHeight(width)
	if len(m.clients) == 0 {
		fixed += 4
	}
	if m.focusIdx == 0 {
		fixed += m.singBoxInspectorLineCount() + 2
	} else if c, ok := m.focusedClient(); ok {
		fixed += m.clientInspectorLineCount(c) + 2
	}
	return fixed
}

const (
	logTimeW   = 9
	logLevelW  = 6
	logSourceW = 8
	logClientW = 12
)

func (m model) renderLogHeader(width int) string {
	if width >= 150 {
		return headerStyle.Render(
			padRight("TIME", logTimeW) +
				padRight("LVL", logLevelW) +
				padRight("SRC", logSourceW) +
				padRight("CLIENT", logClientW) +
				"MESSAGE")
	}
	if width >= 80 {
		return headerStyle.Render(
			padRight("TIME", logTimeW) +
				padRight("LVL", logLevelW) +
				padRight("SRC", logSourceW) +
				"MESSAGE")
	}
	return headerStyle.Render(padRight("TIME", logTimeW) + "MESSAGE")
}

// renderLogLine formats one log entry in columns (or fallback compact form
// for narrow terminals). The original LogEntry.Msg may have a leading
// timestamp (sing-box stdout) — stripLeadingTime removes it so the user
// doesn't see the same minute printed twice.
func renderLogLine(e events.LogEntry, width int) string {
	t := dimStyle.Render(padRight(e.At.Format("15:04:05"), logTimeW))
	lvl := lvlStyle(e.Level).Render(padRight(shortLevel(e.Level), logLevelW))
	src := srcStyle(e.Source).Render(padRight(shortSource(e.Source), logSourceW))
	msg := displayLogMessage(e)

	if width >= 150 {
		client := truncateMiddle(e.Client, logClientW-1)
		clientCol := clientColStyle.Render(padRight(client, logClientW))
		return clampVisibleWidth(t+lvl+src+clientCol+colorizeMsg(e, msg), width)
	}
	if width >= 80 {
		if e.Client != "" {
			msg = "[" + e.Client + "] " + msg
		}
		return clampVisibleWidth(t+lvl+src+colorizeMsg(e, msg), width)
	}
	if e.Client != "" {
		msg = "[" + e.Client + "] " + msg
	}
	return clampVisibleWidth(t+colorizeMsg(e, msg), width)
}

func displayLogMessage(e events.LogEntry) string {
	msg := stripLeadingTime(e.Msg)
	if e.Source == events.SrcSingBox {
		msg = stripSingBoxRuntimePrefix(msg)
	}
	return msg
}

// colorizeMsg — apply level/source colour to the message body, falling back
// to plain when no special source matches.
func colorizeMsg(e events.LogEntry, msg string) string {
	switch {
	case e.Level == events.LvlError:
		return lvlErrStyle.Render(msg)
	case e.Level == events.LvlWarn:
		return lvlWarnStyle.Render(msg)
	case e.Source == events.SrcSingBox:
		return srcSingBoxStyle.Render(msg)
	case e.Source == events.SrcSupervisor, e.Source == events.SrcActivator:
		return srcSupStyle.Render(msg)
	}
	return msg
}

func (m model) renderPopupCentered(width int) string {
	popup := renderPopup(m.popup, width, m.height-2-lipgloss.Height(m.renderCommandLegend(width)))
	// Center horizontally with padding lines above/below for breathing room.
	pw := lipgloss.Width(strings.SplitN(popup, "\n", 2)[0])
	pad := (width - pw) / 2
	if pad < 0 {
		pad = 0
	}
	var b strings.Builder
	for _, line := range strings.Split(popup, "\n") {
		b.WriteString(strings.Repeat(" ", pad) + line + "\n")
	}
	return strings.TrimRight(b.String(), "\n")
}

func (m model) renderCommandLegend(width int) string {
	if m.popup != nil {
		if m.popup.isHelp() {
			return renderCommandLegendLine(width, []legendGroup{
				{title: "help", items: []legendItem{{"pgup/pgdn", "scroll"}, {"esc", "close"}, {"?", "close"}}},
				{title: "exit", items: []legendItem{{"ctrl+c", "quit"}}},
			})
		}
		return renderCommandLegendLine(width, []legendGroup{
			{title: "popup", items: []legendItem{{"↑/↓", "navigate"}, {"enter", "select"}, {"esc", "cancel"}}},
			{title: "exit", items: []legendItem{{"ctrl+c", "quit"}}},
		})
	}
	if m.traceFocused {
		return renderCommandLegendLine(width, []legendGroup{
			{title: "trace", items: []legendItem{{"enter", "run"}, {"esc", "leave URL"}}},
			{title: "exit", items: []legendItem{{"ctrl+c", "quit"}}},
		})
	}
	if m.activeTab != tabDashboard {
		return m.renderSecondaryLegend(width)
	}
	showEnter := m.activeTab == tabDashboard && !m.dashboardDetail ||
		(m.activeTab == tabRouting || m.activeTab == tabConflicts) && m.flowDepth < 2
	nav := []legendItem{{"1-7", "tabs"}, {"↑/↓", "select"}}
	if showEnter {
		nav = append(nav, legendItem{"enter", "open"})
	}
	nav = append(nav, legendItem{"b", "back"}, legendItem{"pg", "page"}, legendItem{"?", "help"})
	if width < 82 {
		return lipgloss.JoinVertical(lipgloss.Left,
			renderCommandLegendLine(width, []legendGroup{
				{items: nav},
			}),
			renderCommandLegendLine(width, []legendGroup{
				{items: []legendItem{{"r/m", "routing"}, {"w", "config"}, {"o", "owner"}, {"n", "client"}, {"q", "quit"}}},
			}),
		)
	}
	if width < 132 {
		return lipgloss.JoinVertical(lipgloss.Left,
			renderCommandLegendLine(width, []legendGroup{
				{items: nav},
			}),
			renderCommandLegendLine(width, []legendGroup{
				{items: []legendItem{{"r/m", "routing"}, {"w", "config"}, {"o", "owner"}, {"n", "client"}, {"d", "doctor"}, {"t", "trace"}, {"q", "quit"}}},
			}),
		)
	}
	context := []legendItem{{"r/m", "routing"}, {"o", "owner"}, {"n", "client"}, {"p", "profile"}}
	switch m.activeTab {
	case tabDashboard:
		context = append(context, legendItem{"a", "actions"})
	case tabRouting:
		context = append(context, legendItem{"t", "trace"}, legendItem{"d", "doctor"})
	case tabConflicts:
		context = append(context, legendItem{"e", "split routes"})
	case tabControl:
		context = append(context, legendItem{"x", "metric"}, legendItem{"v", "disable TUN"}, legendItem{"u", "enable TUN"})
	case tabLenses:
		context = append(context, legendItem{"g", "lens"}, legendItem{"f", "filter"})
	case tabSysProxy:
		context = append(context, legendItem{"s", "set proxy"}, legendItem{"x", "proxy off"})
	}
	context = append(context, legendItem{"q", "quit"})
	return lipgloss.JoinVertical(lipgloss.Left,
		renderCommandLegendLine(width, []legendGroup{{title: "navigate", items: nav}}),
		renderCommandLegendLine(width, []legendGroup{{title: "actions", items: context}}),
	)
}

type legendGroup struct {
	title string
	items []legendItem
}

type legendItem struct {
	key   string
	label string
}

func renderCommandLegendLine(width int, groups []legendGroup) string {
	if width <= 0 {
		width = defaultWidth
	}
	parts := make([]string, 0, len(groups))
	for _, group := range groups {
		items := make([]string, 0, len(group.items))
		for _, item := range group.items {
			items = append(items, commandKeyStyle().Render(" "+item.key+" ")+" "+item.label)
		}
		groupText := strings.Join(items, "  ")
		if group.title != "" && width >= 132 {
			groupText = commandLegendTitleStyle().Render(group.title) + "  " + groupText
		}
		parts = append(parts, groupText)
	}
	line := " " + strings.Join(parts, commandLegendSeparator(width)) + " "
	line = clampVisibleWidth(line, width)
	return commandLegendBarStyle(width).Render(padRight(line, width))
}

func commandLegendSeparator(width int) string {
	if width < 82 || shouldUseASCIIGlyphs() {
		return dimStyle.Render("  |  ")
	}
	return dimStyle.Render("  │  ")
}

func commandLegendBarStyle(width int) lipgloss.Style {
	style := lipgloss.NewStyle().
		Foreground(lipgloss.Color("#D6E4F0")).
		Background(lipgloss.Color("#0D1722"))
	if width > 0 {
		style = style.Width(width)
	}
	return style
}

func commandLegendTitleStyle() lipgloss.Style {
	return lipgloss.NewStyle().
		Foreground(lipgloss.Color("#9FC8E8")).
		Background(lipgloss.Color("#0D1722")).
		Bold(true)
}

func commandKeyStyle() lipgloss.Style {
	return lipgloss.NewStyle().
		Foreground(lipgloss.Color("#06111D")).
		Background(colWarn).
		Bold(true)
}

func formatDuration(d time.Duration) string {
	d = d.Round(time.Second)
	h := int(d / time.Hour)
	d -= time.Duration(h) * time.Hour
	min := int(d / time.Minute)
	d -= time.Duration(min) * time.Minute
	s := int(d / time.Second)
	return fmt.Sprintf("%02d:%02d:%02d", h, min, s)
}

func tickEvery(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(t time.Time) tea.Msg { return tickMsg(t) })
}
