package ui

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/charmbracelet/x/ansi"

	"singbox-watchdog/internal/events"
)

func profileClientsFixture() map[string][]ClientRow {
	return map[string][]ClientRow{
		"home": {{Name: "ov-home", RunBy: "attach", Type: "tunnel", Adapter: "OV-Home"}},
		"corp": {{Name: "ac-corp", RunBy: "attach", Type: "tunnel", Adapter: "Cisco AnyConnect"}},
		"corp-full": {
			{Name: "ac-corp", RunBy: "attach", Type: "tunnel", Adapter: "Cisco AnyConnect"},
			{Name: "ov-home", RunBy: "attach", Type: "tunnel", Adapter: "OV-Home"},
			{Name: "karing", RunBy: "launch", Type: "proxy", Port: 7890},
		},
	}
}

// ---- focus navigation ----

func TestFocus_NavigationWraps(t *testing.T) {
	m := newModelWithProfiles(10, "corp-full", profileClientsFixture(), make(chan events.Command, 4))
	if m.focusIdx != 0 {
		t.Fatalf("initial focusIdx = %d, want 0", m.focusIdx)
	}

	// Down twice → idx 2 (sing-box is idx 0, clients start at 1).
	m = sendKey(m, keyMsgFor("down"))
	m = sendKey(m, keyMsgFor("down"))
	if m.focusIdx != 2 {
		t.Errorf("after 2×down: focusIdx = %d, want 2", m.focusIdx)
	}
	// Two more → pass the last client and wrap to sing-box.
	m = sendKey(m, keyMsgFor("down"))
	m = sendKey(m, keyMsgFor("down"))
	if m.focusIdx != 0 {
		t.Errorf("after wrap-down: focusIdx = %d, want 0", m.focusIdx)
	}
	// Up from 0 → wrap to last.
	m = sendKey(m, keyMsgFor("up"))
	if m.focusIdx != 3 {
		t.Errorf("after wrap-up: focusIdx = %d, want 3", m.focusIdx)
	}
}

func TestFocus_RestartSendsCommand(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModelWithProfiles(10, "corp-full", profileClientsFixture(), cmdCh)
	m = sendKey(m, keyMsgFor("down"))
	m = sendKey(m, keyMsgFor("down"))
	m = sendKey(m, keyMsgFor("n"))
	select {
	case cmd := <-cmdCh:
		rc, ok := cmd.(events.CmdRestartClient)
		if !ok {
			t.Fatalf("got %T, want CmdRestartClient", cmd)
		}
		if rc.Name != "ov-home" {
			t.Errorf("CmdRestartClient.Name = %q, want %q", rc.Name, "ov-home")
		}
	default:
		t.Error("no command sent on 'n' key")
	}
}

// The header chip that asks for [n] names the client [n] restarts, whatever
// card is focused (2026-10-27: focus sat on the sing-box card, [n] did nothing
// while the chip said "restart it [n]").
func TestFocus_RestartFollowsHeaderChipAskingForN(t *testing.T) {
	rows := []ClientRow{
		{Name: "home", RunBy: "cli", Type: "tunnel", Adapter: "TAP-home"},
		{Name: "corp-vpn", RunBy: "cli", Type: "tunnel", Adapter: "TAP"},
	}
	for _, tc := range []struct {
		name  string
		downs int // 0 = sing-box card, 1 = "home"
	}{{"sing-box card focused", 0}, {"another client focused", 1}} {
		t.Run(tc.name, func(t *testing.T) {
			cmdCh := make(chan events.Command, 4)
			m := newModelWithClients(10, "p", rows, cmdCh)
			m.applyEvent(events.Event{Client: "home", Kind: events.Running, At: time.Now()})
			m.applyEvent(events.Event{Client: "corp-vpn", Kind: events.Frozen, At: time.Now()})
			m.applyEvent(events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: events.ConfigFinding{
				Level:      events.SevError,
				Field:      "runtime.client.corp-vpn.needs_user",
				Client:     "corp-vpn",
				Message:    "corp-vpn: the client tool reports the login was rejected (exit 77) — automatic attempts stopped",
				Suggestion: "check the saved password/TOTP, then restart it [n]",
			}})
			if chip, _ := m.headerAttentionText(); !strings.Contains(chip, "corp-vpn") || !strings.Contains(chip, "[n]") {
				t.Fatalf("precondition: header chip = %q, want corp-vpn asking for [n]", chip)
			}
			for i := 0; i < tc.downs; i++ {
				m = sendKey(m, keyMsgFor("down"))
			}
			m = sendKey(m, keyMsgFor("n"))
			select {
			case cmd := <-cmdCh:
				if rc, ok := cmd.(events.CmdRestartClient); !ok || rc.Name != "corp-vpn" {
					t.Errorf("got %#v, want CmdRestartClient{corp-vpn}", cmd)
				}
			default:
				t.Error("no command sent on 'n' while the header chip asks for [n]")
			}
		})
	}
}

// A chip that does not ask for [n] leaves [n] on the focused card.
func TestFocus_RestartIgnoresHeaderChipWithoutN(t *testing.T) {
	rows := []ClientRow{
		{Name: "home", RunBy: "cli", Type: "tunnel", Adapter: "TAP-home"},
		{Name: "corp-vpn", RunBy: "cli", Type: "tunnel", Adapter: "TAP"},
	}
	cmdCh := make(chan events.Command, 4)
	m := newModelWithClients(10, "p", rows, cmdCh)
	m.applyEvent(events.Event{Client: "home", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "corp-vpn", Kind: events.Frozen, At: time.Now()})
	if chip, _ := m.headerAttentionText(); !strings.Contains(chip, "corp-vpn") || strings.Contains(chip, "[n]") {
		t.Fatalf("precondition: header chip = %q, want corp-vpn without [n]", chip)
	}
	m = sendKey(m, keyMsgFor("n"))
	select {
	case cmd := <-cmdCh:
		t.Errorf("sing-box card focused, chip without [n]: no command expected, got %#v", cmd)
	default:
	}
	m = sendKey(m, keyMsgFor("down"))
	m = sendKey(m, keyMsgFor("n"))
	select {
	case cmd := <-cmdCh:
		if rc, ok := cmd.(events.CmdRestartClient); !ok || rc.Name != "home" {
			t.Errorf("got %#v, want CmdRestartClient{home} (the focused card)", cmd)
		}
	default:
		t.Error("no command sent on 'n' for the focused card")
	}
}

func TestFocus_RestartNoOpWhenEmpty(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModel(10, cmdCh)
	m = sendKey(m, keyMsgFor("n"))
	select {
	case cmd := <-cmdCh:
		t.Errorf("no command should be sent when no clients; got %T", cmd)
	default:
	}
}

// ---- popup ----

func TestPopup_OpensWithActiveSelected(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m = sendKey(m, keyMsgFor("p"))
	if m.popup == nil {
		t.Fatal("popup should be open after 'p'")
	}
	if m.popup.current() != "corp" {
		t.Errorf("popup should start on active profile %q, got %q", "corp", m.popup.current())
	}
}

func TestPopup_EnterSendsSwitchProfile(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), cmdCh)
	// Open popup, navigate to another profile (sorted: corp, corp-full, home).
	m = sendKey(m, keyMsgFor("p"))
	m = sendKey(m, keyMsgFor("down")) // corp → corp-full
	m = sendKey(m, keyMsgFor("enter"))
	if m.popup != nil {
		t.Error("popup should close after enter")
	}
	select {
	case cmd := <-cmdCh:
		sw, ok := cmd.(events.CmdSwitchProfile)
		if !ok {
			t.Fatalf("got %T, want CmdSwitchProfile", cmd)
		}
		if sw.Name != "corp-full" {
			t.Errorf("CmdSwitchProfile.Name = %q, want %q", sw.Name, "corp-full")
		}
	default:
		t.Error("no command sent on enter")
	}
}

func TestPopup_EnterOnActiveSendsNothing(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), cmdCh)
	m = sendKey(m, keyMsgFor("p"))
	// Active is "corp" (already selected); enter should close popup w/o command.
	m = sendKey(m, keyMsgFor("enter"))
	if m.popup != nil {
		t.Error("popup should close")
	}
	select {
	case cmd := <-cmdCh:
		t.Errorf("no command should be sent when re-selecting active profile; got %T", cmd)
	default:
	}
}

func TestPopup_EscClosesWithoutCommand(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), cmdCh)
	m = sendKey(m, keyMsgFor("p"))
	m = sendKey(m, keyMsgFor("esc"))
	if m.popup != nil {
		t.Error("popup should close on esc")
	}
	select {
	case cmd := <-cmdCh:
		t.Errorf("no command on esc; got %T", cmd)
	default:
	}
}

func TestPopup_HidesClientsAndLogs(t *testing.T) {
	m := newModelWithProfiles(10, "corp-full", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.height = 60
	// Seed one log line + make ov-home Down; runtime actions now live on the
	// Conflicts tab, while Clients keeps the log pane visible. WARN level so the
	// line survives the supervisor-INFO filter (default Source is SrcSupervisor)
	// — this test only cares that the popup hides whatever the log pane shows.
	m.appendLog(events.LogEntry{At: time.Now(), Level: events.LvlWarn, Msg: "before popup"})
	m.applyEvent(events.Event{Client: "ov-home", Kind: events.Exited, At: time.Now()})
	if !strings.Contains(m.renderString(), "before popup") {
		t.Fatal("precondition failed: log line should be visible")
	}
	m = sendKey(m, keyMsgFor("p"))
	v := m.renderString()
	if strings.Contains(v, "before popup") {
		t.Error("log pane should be hidden while popup is open")
	}
	if !strings.Contains(v, "Client profile") {
		t.Error("popup title should appear in View")
	}
}

// ---- ProfileSwitched event handling ----

func TestModel_ProfileSwitchedUpdatesClients(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	// Seed a client state for ac-corp (which exists in both "corp" and "corp-full").
	m.applyEvent(events.Event{Client: "ac-corp", Kind: events.Running, At: time.Now()})
	// And a state for an unrelated name that shouldn't appear in "corp-full"
	// — we want the pruning path to drop it.
	m.clientState["ghost"] = clientState{kind: events.Exited, at: time.Now()}

	m.applyEvent(events.Event{Kind: events.ProfileSwitched, Profile: "corp-full", At: time.Now()})

	if m.activeProfile != "corp-full" {
		t.Errorf("activeProfile = %q, want %q", m.activeProfile, "corp-full")
	}
	if len(m.clients) != 3 {
		t.Errorf("len(clients) = %d, want 3", len(m.clients))
	}
	if _, ok := m.clientState["ghost"]; ok {
		t.Error("pruning should remove clientState entries for clients not in the new profile")
	}
	// ac-corp is in both — its state must survive.
	if m.clientState["ac-corp"].kind != events.Running {
		t.Errorf("ac-corp state should survive profile switch; got %v", m.clientState["ac-corp"].kind)
	}
}

func TestModel_ProfileSwitchedUnknownIsNoOp(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	before := m.activeProfile
	m.applyEvent(events.Event{Kind: events.ProfileSwitched, Profile: "nonexistent"})
	if m.activeProfile != before {
		t.Errorf("unknown profile should not swap; got %q", m.activeProfile)
	}
}

// ---- log format / boxed render ----

func TestRender_NoDoubleTime(t *testing.T) {
	at, _ := time.Parse("15:04:05", "15:04:05")
	e := events.LogEntry{
		At:     at,
		Level:  events.LvlInfo,
		Source: events.SrcSingBox,
		Msg:    "2026-04-22 15:04:10 INFO tunnel started",
	}
	line := renderLogLine(e, 120)
	if strings.Contains(line, "2026-04-22") {
		t.Errorf("rendered line should not contain the stripped date; got %q", line)
	}
	if !strings.Contains(line, "tunnel started") {
		t.Errorf("rendered line should keep the substantive message; got %q", line)
	}
}

func TestRender_HasBoxedSections(t *testing.T) {
	// Force the unicode glyph path deterministically, independent of the ambient
	// WATCHDOG_TUI_SPINNER env (a "hidden"/"ascii" value would replace the box
	// glyphs with spaces / "+-|" and fail this assertion). Mirrors the spinner
	// tests' neutralization.
	orig := currentTerminalDiagnostics
	defer func() { currentTerminalDiagnostics = orig }()
	currentTerminalDiagnostics = TerminalDiagnostics{}
	t.Setenv("WATCHDOG_TUI_SPINNER", "")

	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning // past the loader, so renderString shows the dashboard (unicode boxes), not the ASCII loader screen
	m.width, m.height = 120, 40
	v := m.renderString()
	for _, glyph := range []string{"╭", "╰", "│"} {
		if !strings.Contains(v, glyph) {
			t.Errorf("View should contain border glyph %q at width 120", glyph)
		}
	}
}

func TestRender_UsesASCIIBordersInASCIIFallback(t *testing.T) {
	orig := currentTerminalDiagnostics
	defer func() { currentTerminalDiagnostics = orig }()
	currentTerminalDiagnostics = TerminalDiagnostics{Prepared: true, OutputCPAfter: 866, SetOutputErr: "failed"}
	t.Setenv("WATCHDOG_TUI_SPINNER", "")

	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.width, m.height = 120, 40
	v := m.renderString()
	for _, glyph := range []string{"╭", "╰", "│", "─", "╮", "╯", "●", "✗", "—", "…", "↑", "↓"} {
		if strings.Contains(v, glyph) {
			t.Fatalf("ASCII fallback render should not contain Unicode UI glyph %q:\n%s", glyph, v)
		}
	}
	for _, glyph := range []string{"+", "-", "|"} {
		if !strings.Contains(v, glyph) {
			t.Fatalf("ASCII fallback render should contain border glyph %q:\n%s", glyph, v)
		}
	}
}

func TestHeader_ASCIIHintSuggestsWindowsTerminal(t *testing.T) {
	orig := currentTerminalDiagnostics
	defer func() { currentTerminalDiagnostics = orig }()
	currentTerminalDiagnostics = TerminalDiagnostics{Prepared: true, OutputCPAfter: 866, SetOutputErr: "failed"}
	t.Setenv("WATCHDOG_TUI_SPINNER", "")

	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 140, 40
	header := strings.Split(m.renderString(), "\n")[0]
	if !strings.Contains(header, "For better UI Install Windows Terminal") {
		t.Fatalf("ASCII dashboard header should suggest Windows Terminal:\n%s", header)
	}
	if !strings.Contains(header, ":") {
		t.Fatalf("dashboard header should still include the clock:\n%s", header)
	}
	if strings.Index(header, "For better UI Install Windows Terminal") > strings.LastIndex(header, ":") {
		t.Fatalf("Windows Terminal hint should be left of the clock:\n%s", header)
	}
}

func TestHeader_ASCIIHintHiddenWhenTooNarrow(t *testing.T) {
	orig := currentTerminalDiagnostics
	defer func() { currentTerminalDiagnostics = orig }()
	currentTerminalDiagnostics = TerminalDiagnostics{Prepared: true, OutputCPAfter: 866, SetOutputErr: "failed"}
	t.Setenv("WATCHDOG_TUI_SPINNER", "")

	m := newModelWithProfiles(10, "very-long-profile-name", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 42, 20
	header := strings.Split(m.renderString(), "\n")[0]
	if strings.Contains(header, "For better UI Install Windows Terminal") {
		t.Fatalf("narrow header should hide Windows Terminal hint:\n%s", header)
	}
}

func TestRender_FlowHintsLiveUnderTabs(t *testing.T) {
	cases := []struct {
		tab  dashboardTab
		want string
	}{
		{tabDashboard, "Choose diagnose or edit routes from one place."},
		{tabRouting, "Trace a URL, read diagnostic advice, and check the live stack flow."},
		{tabConflicts, "Change sites, IPs, apps, DNS, and target clients."},
		{tabControl, "Inspect live Windows ownership and run explicit control actions."},
		{tabConnections, "Live traffic, recent failures, and reachability checks. Policy: [3] Edit routes."},
		{tabSysProxy, "Windows proxy layers, Pilot endpoints, and incoming connections."},
	}
	for _, tc := range cases {
		m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
		m.startupPhase = loaderPhaseRunning
		m.activeTab = tc.tab
		m.width, m.height = 180, 50
		v := m.renderString()
		if strings.Contains(v, "What do you need?") {
			t.Fatalf("flow entry box should be removed:\n%s", v)
		}
		if !strings.Contains(v, tc.want) {
			t.Fatalf("active tab hint %q missing:\n%s", tc.want, v)
		}
		for _, other := range cases {
			if other.tab != tc.tab && strings.Contains(v, other.want) {
				t.Fatalf("inactive tab hint %q should not be visible for tab %v:\n%s", other.want, tc.tab, v)
			}
		}
	}
}

func TestRender_LogTableHeader(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 180, 50
	m.appendLog(events.LogEntry{At: time.Now(), Level: events.LvlInfo, Msg: "hello"})
	v := m.renderString()
	for _, want := range []string{"TIME", "LVL", "SRC", "CLIENT", "MESSAGE"} {
		if !strings.Contains(v, want) {
			t.Errorf("log header missing %q; view:\n%s", want, v)
		}
	}
}

func TestRender_LogTableOmitsClientColumnBeforeWideLayout(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 120, 40
	m.appendLog(events.LogEntry{At: time.Now(), Level: events.LvlInfo, Msg: "hello"})
	v := m.renderLogsBox(120)
	if strings.Contains(v, "CLIENT") {
		t.Fatalf("medium log table should not spend width on CLIENT column:\n%s", v)
	}
}

func TestRender_SingBoxLogLineStripsRuntimeNoise(t *testing.T) {
	at, _ := time.Parse("15:04:05", "22:26:00")
	e := events.LogEntry{
		At:     at,
		Level:  events.LvlWarn,
		Source: events.SrcSingBox,
		Msg:    "INFO[0019] [1529799307 0ms] inbound/tun[0]: inbound packet connection from 172.19.0.1:59329",
	}
	line := renderLogLine(e, 120)
	for _, bad := range []string{"INFO[0019]", "1529799307"} {
		if strings.Contains(line, bad) {
			t.Fatalf("sing-box runtime prefix should be stripped, got %q", line)
		}
	}
	if !strings.Contains(line, "inbound/tun[0]") {
		t.Fatalf("substantive sing-box message should remain, got %q", line)
	}
	if w := ansi.StringWidth(line); w > 120 {
		t.Fatalf("line width = %d, want <= 120: %q", w, line)
	}
}

func TestRender_SingBoxANSILevelPrefixStripsRuntimeNoise(t *testing.T) {
	at, _ := time.Parse("15:04:05", "22:26:00")
	e := events.LogEntry{
		At:     at,
		Level:  events.LvlInfo,
		Source: events.SrcSingBox,
		Msg:    "\x1b[36mINFO\x1b[0m[0006] [372925077 0ms] inbound/tun[tun-in]: inbound packet connection",
	}
	line := renderLogLine(e, 120)
	for _, bad := range []string{"INFO[0006]", "\x1b[36mINFO", "372925077"} {
		if strings.Contains(line, bad) {
			t.Fatalf("sing-box ANSI runtime prefix should be stripped, got %q", line)
		}
	}
	if !strings.Contains(line, "inbound/tun[tun-in]") {
		t.Fatalf("substantive sing-box message should remain, got %q", line)
	}
}

func TestResize_ForcesClearScreen(t *testing.T) {
	// Resize must return a non-nil tea.Cmd so Bubbletea repaints the full
	// frame; without it the AltScreen diff-render leaves ghost lines on
	// Windows when panel count changes between the old and new width.
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	_, cmd := m.Update(tea.WindowSizeMsg{Width: 120, Height: 40})
	if cmd == nil {
		t.Fatal("WindowSizeMsg should return a ClearScreen cmd, got nil")
	}
	// Same in wizard mode.
	m2 := modelWithWizardDeps(t, make(chan events.Command, 4))
	m2 = sendKey(m2, keyMsgFor("w"))
	if m2.wizard == nil {
		t.Fatal("precondition: wizard must be open")
	}
	_, cmd = m2.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	if cmd == nil {
		t.Fatal("WindowSizeMsg (wizard active) should return a ClearScreen cmd, got nil")
	}
}

func TestInit_ForcesInitialClearScreen(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	if cmd := m.Init(); cmd == nil {
		t.Fatal("Init should return a command batch containing ClearScreen")
	}
}

func TestResize_FrameFitsWindowAndLogViewport(t *testing.T) {
	m := newModelWithProfiles(10, "corp-full", profileClientsFixture(), make(chan events.Command, 4))
	next, _ := m.Update(tea.WindowSizeMsg{Width: 72, Height: 18})
	m = next.(model)
	m.appendLog(events.LogEntry{
		At:     time.Now(),
		Level:  events.LvlWarn,
		Source: events.SrcSingBox,
		Client: "very-long-client-name-that-would-wrap-without-clipping",
		Msg:    strings.Repeat("message ", 40),
	})
	if got, want := m.logView.Width(), logViewportWidth(72); got != want {
		t.Fatalf("log viewport width = %d, want %d", got, want)
	}
	lines := strings.Split(m.renderString(), "\n")
	if len(lines) != 18 {
		t.Fatalf("rendered frame has %d lines, want 18", len(lines))
	}
	for i, line := range lines {
		if w := ansi.StringWidth(line); w > 72 {
			t.Fatalf("line %d width = %d, want <= 72: %q", i+1, w, line)
		}
	}
}

func TestResize_DashboardTabsFitWindow(t *testing.T) {
	for _, size := range []struct {
		width  int
		height int
	}{
		{50, 14},
		{72, 18},
		{96, 24},
		{120, 34},
		{150, 42},
		{180, 50},
	} {
		for _, tab := range []dashboardTab{tabDashboard, tabRouting, tabConflicts, tabControl, tabConnections, tabLenses} {
			m := newModelWithProfiles(10, "corp-full", profileClientsFixture(), make(chan events.Command, 4))
			m.startupPhase = loaderPhaseRunning
			m.activeTab = tab
			m.width, m.height = size.width, size.height
			m.appendLog(events.LogEntry{
				At:     time.Now(),
				Level:  events.LvlInfo,
				Source: events.SrcSupervisor,
				Client: "very-long-client-name-that-must-not-wrap",
				Msg:    strings.Repeat("resize-safe message ", 20),
			})

			lines := strings.Split(m.renderString(), "\n")
			if len(lines) != size.height {
				t.Fatalf("tab %v at %dx%d rendered %d lines", tab, size.width, size.height, len(lines))
			}
			for i, line := range lines {
				if w := ansi.StringWidth(line); w > size.width {
					t.Fatalf("tab %v at %dx%d line %d width = %d: %q", tab, size.width, size.height, i+1, w, line)
				}
			}
		}
	}
}

func TestRender_NarrowWidthDropsSourceColumn(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.width, m.height = 50, 30
	v := m.renderString()
	// At width 50 we drop everything: no CLIENT header, no SRC header.
	if strings.Contains(v, "CLIENT") {
		t.Errorf("narrow width should not print CLIENT header; view:\n%s", v)
	}
}

// ---- helpers ----

func sendKey(m model, k tea.KeyMsg) model {
	next, _ := m.Update(k)
	return next.(model)
}
