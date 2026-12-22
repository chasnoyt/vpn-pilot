package ui

import (
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/buildinfo"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/wizard"
)

// ---- formatDuration ----

func TestFormatDuration(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{0, "00:00:00"},
		{time.Second, "00:00:01"},
		{time.Minute, "00:01:00"},
		{time.Hour, "01:00:00"},
		{time.Hour + 2*time.Minute + 3*time.Second, "01:02:03"},
		{99*time.Hour + 59*time.Minute + 59*time.Second, "99:59:59"},
	}
	for _, tc := range cases {
		if got := formatDuration(tc.d); got != tc.want {
			t.Errorf("formatDuration(%v) = %q, want %q", tc.d, got, tc.want)
		}
	}
}

// ---- appendLog ring buffer ----

func TestAppendLog_RingBuffer(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	entry := events.LogEntry{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSupervisor, Msg: "test"}

	// Fill past cap — should not panic, length capped at logRingCap.
	for i := 0; i < logRingCap+50; i++ {
		m.appendLog(entry)
	}
	if len(m.logs) != logRingCap {
		t.Errorf("len(logs) = %d after overflow, want %d", len(m.logs), logRingCap)
	}
}

func TestAppendLog_PreservesOrder(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	for i := 0; i < 3; i++ {
		m.appendLog(events.LogEntry{Msg: string(rune('A' + i))})
	}
	if m.logs[0].Msg != "A" || m.logs[2].Msg != "C" {
		t.Errorf("unexpected order: %v", m.logs)
	}
}

// ---- applyEvent state transitions ----

func TestApplyEvent_Running(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	now := time.Now()
	m.applyEvent(events.Event{Kind: events.Running, PID: 12345, At: now})

	if m.pid != 12345 {
		t.Errorf("pid = %d, want 12345", m.pid)
	}
	if m.startedAt.IsZero() {
		t.Error("startedAt should be set after Running event")
	}
	if m.state != events.Running {
		t.Errorf("state = %v, want Running", m.state)
	}
}

func TestApplyEvent_Exited_ClearsPID(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.Running, PID: 42, At: time.Now()})
	m.applyEvent(events.Event{Kind: events.Exited})

	if m.pid != 0 {
		t.Errorf("pid should be cleared on Exited, got %d", m.pid)
	}
	if !m.startedAt.IsZero() {
		t.Error("startedAt should be cleared on Exited")
	}
}

func TestApplyEvent_Attempt(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.Starting, Attempt: 3})
	if m.attempt != 3 {
		t.Errorf("attempt = %d, want 3", m.attempt)
	}
}

// ---- Update message handling ----

func TestUpdate_EventMsg(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	ev := events.Event{Kind: events.Running, PID: 99, At: time.Now()}
	updated, _ := m.Update(eventMsg(ev))
	nm := updated.(model)
	if nm.state != events.Running {
		t.Errorf("state after eventMsg = %v, want Running", nm.state)
	}
}

func TestUpdate_LogMsg(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	entry := events.LogEntry{At: time.Now(), Level: events.LvlInfo, Msg: "hello"}
	updated, _ := m.Update(logMsg(entry))
	nm := updated.(model)
	if len(nm.logs) != 1 || nm.logs[0].Msg != "hello" {
		t.Errorf("log not appended via Update: %v", nm.logs)
	}
}

func TestUpdate_ClearKey(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.appendLog(events.LogEntry{Msg: "existing"})

	clearKey := tea.KeyPressMsg{Code: 'c', Text: "c"}
	updated, _ := m.Update(clearKey)
	nm := updated.(model)
	if len(nm.logs) != 0 {
		t.Errorf("logs not cleared by 'c' key: len=%d", len(nm.logs))
	}
	if strings.Contains(nm.renderLogsBox(120), "existing") {
		t.Fatalf("cleared log viewport still renders old content:\n%s", nm.renderLogsBox(120))
	}
}

func TestUpdate_LogBatchMsg_RebuildsOnceAndCapsRing(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	batch := make([]events.LogEntry, 0, logRingCap+25)
	for i := 0; i < logRingCap+25; i++ {
		batch = append(batch, events.LogEntry{At: time.Now(), Level: events.LvlInfo, Msg: fmt.Sprintf("line-%03d", i)})
	}

	updated, _ := m.Update(logBatchMsg(batch))
	nm := updated.(model)
	if len(nm.logs) != logRingCap {
		t.Fatalf("len(logs) = %d after batch overflow, want %d", len(nm.logs), logRingCap)
	}
	if nm.logs[0].Msg != "line-025" || nm.logs[len(nm.logs)-1].Msg != "line-524" {
		t.Fatalf("batch ring order/cap broken: first=%q last=%q", nm.logs[0].Msg, nm.logs[len(nm.logs)-1].Msg)
	}
	rendered := nm.renderLogsBox(120)
	if strings.Contains(rendered, "line-000") {
		t.Fatalf("rendered logs retained dropped ring entry:\n%s", rendered)
	}
}

func TestLogPane_DashboardFiltersNoisySingBoxInfo(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.activeTab = tabDashboard
	m.appendLogs([]events.LogEntry{
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSingBox, Msg: "inbound packet connection"},
		{At: time.Now(), Level: events.LvlWarn, Source: events.SrcSingBox, Msg: "dns exchange failed"},
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcActivator, Client: "ov-home", Msg: "ov-home is up"},
	})

	rendered := m.renderLogsBox(120)
	if !strings.Contains(rendered, "Operations") {
		t.Fatalf("Dashboard should render the Operations log panel:\n%s", rendered)
	}
	if strings.Contains(rendered, "inbound packet connection") {
		t.Fatalf("Dashboard should hide noisy sing-box INFO logs:\n%s", rendered)
	}
	for _, want := range []string{"dns exchange failed", "ov-home is up"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("Dashboard missing %q:\n%s", want, rendered)
		}
	}
}

func TestLogPane_DiagnoseKeepsRuntimeAndClientContext(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.activeTab = tabRouting
	m.appendLogs([]events.LogEntry{
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSingBox, Msg: "route selected via tun"},
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcActivator, Client: "ac-corp", Msg: "ac-corp is up"},
		{At: time.Now(), Level: events.LvlWarn, Source: events.SrcSupervisor, Msg: "probe warning"},
	})

	rendered := m.renderLogsBox(120)
	if !strings.Contains(rendered, "Diagnostics") {
		t.Fatalf("diagnose tab should render the Diagnostics log panel:\n%s", rendered)
	}
	for _, want := range []string{"route selected via tun", "ac-corp is up", "probe warning"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("diagnose tab missing %q:\n%s", want, rendered)
		}
	}
}

func TestLogPane_EditRoutesHidesRuntimeNoise(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.activeTab = tabConflicts
	m.appendLogs([]events.LogEntry{
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSingBox, Msg: "runtime packet noise"},
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcActivator, Client: "ov-home", Msg: "ov-home is up"},
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSupervisor, Msg: "profile switched to corp"},
		{At: time.Now(), Level: events.LvlWarn, Source: events.SrcSingBox, Msg: "route warning"},
	})

	rendered := m.renderLogsBox(120)
	if !strings.Contains(rendered, "Policy changes") {
		t.Fatalf("edit routes tab should render the Policy changes log panel:\n%s", rendered)
	}
	// "profile switched to corp" is supervisor INFO — now hidden in every TUI
	// pane (2026-06-20); only WARN/ERROR survive on this tab.
	for _, hidden := range []string{"runtime packet noise", "ov-home is up", "profile switched to corp"} {
		if strings.Contains(rendered, hidden) {
			t.Fatalf("edit routes tab should hide %q:\n%s", hidden, rendered)
		}
	}
	for _, want := range []string{"route warning"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("edit routes tab missing %q:\n%s", want, rendered)
		}
	}
}

func TestLogPane_ClearKeyClearsEveryTabView(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.appendLogs([]events.LogEntry{
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcActivator, Client: "ov-home", Msg: "operation marker"},
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSingBox, Msg: "diagnostic marker"},
		{At: time.Now(), Level: events.LvlInfo, Source: events.SrcSupervisor, Msg: "policy marker"},
	})

	updated, _ := m.Update(tea.KeyPressMsg{Code: 'c', Text: "c"})
	nm := updated.(model)
	if len(nm.logs) != 0 {
		t.Fatalf("logs not cleared by 'c' key: len=%d", len(nm.logs))
	}
	for _, tab := range []dashboardTab{tabDashboard, tabRouting, tabConflicts, tabControl, tabConnections} {
		nm.activeTab = tab
		rendered := nm.renderLogsBox(120)
		for _, marker := range []string{"operation marker", "diagnostic marker", "policy marker"} {
			if strings.Contains(rendered, marker) {
				t.Fatalf("cleared %v log view still contains %q:\n%s", tab, marker, rendered)
			}
		}
		if !strings.Contains(rendered, "No ") {
			t.Fatalf("cleared %v log view should render an empty-state line:\n%s", tab, rendered)
		}
	}
}

func TestUpdate_RestartKey_SendsCommand(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModel(10, cmdCh)

	restartKey := tea.KeyPressMsg{Code: 'o', Text: "o"}
	m.Update(restartKey)

	select {
	case cmd := <-cmdCh:
		if _, ok := cmd.(events.CmdRestart); !ok {
			t.Errorf("got command %T, want CmdRestart", cmd)
		}
	default:
		t.Error("no command sent on 'o' key")
	}
}

func TestRenderString_CommandLegendStaysAtBottom(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 118, 24
	m.applyEvent(events.Event{Kind: events.Running, PID: 7, At: time.Now()})

	out := m.renderString()
	lines := strings.Split(out, "\n")
	if len(lines) != m.height {
		t.Fatalf("rendered line count = %d, want %d", len(lines), m.height)
	}
	footer := strings.Join(lines[len(lines)-2:], "\n")
	for _, want := range []string{"1-7", "enter", "r/m", "routing", "w", "config", "o", "owner", "q", "quit"} {
		if !strings.Contains(footer, want) {
			t.Fatalf("bottom command legend missing %q in footer:\n%s", want, footer)
		}
	}
}

func TestRenderCommandLegend_NarrowKeepsCriticalCommands(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	out := m.renderCommandLegend(72)
	for _, want := range []string{"1-7", "r/m", "routing", "w", "config", "o", "owner", "n", "client", "q", "quit"} {
		if !strings.Contains(out, want) {
			t.Fatalf("narrow command legend missing %q:\n%s", want, out)
		}
	}
}

func TestPageScroll_ReachesDiagnoseBottom(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.activeTab = tabRouting
	m.width, m.height = 80, 24
	m.cfg = &config.Config{SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto}}
	seen := ""
	for i := 0; i < 12; i++ {
		seen += m.renderString()
		m.scrollBody(12)
	}
	for _, want := range []string{"Trace URL", "Trace path", "Stack flow", "Diagnostics"} {
		if !strings.Contains(seen, want) {
			t.Fatalf("Diagnose panel %q unreachable with page scroll", want)
		}
	}
}

func TestHelpPopup_ScrollReachesGlossary(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 120, 24
	m.popup = buildHelpPopup(tabDashboard)
	for i := 0; i < 5; i++ {
		m, _ = m.handleKey(keyMsgFor("pgdown"))
	}
	if got := m.renderString(); !strings.Contains(got, "Status glossary") || !strings.Contains(got, "retries slow down") {
		t.Fatalf("help glossary unreachable after paging:\n%s", got)
	}
}

func TestDashboardEnter_OpensFocusedClientInspector(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.focusIdx = 2
	m.enterFlow()
	if !m.dashboardDetail || !strings.Contains(m.renderDashboardTab(100), "ov-home") {
		t.Fatal("Enter did not open the focused client inspector")
	}
	m.backFlow()
	if m.dashboardDetail {
		t.Fatal("Back did not return to the Dashboard overview")
	}
}

func TestSystemClientRefreshInterval_UsesBaseCadence(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.systemScanBusy = false
	m.systemClientsAt = base

	updated, _ := m.handleTick(base.Add(systemClientRefreshInterval - time.Second))
	if updated.(model).systemScanBusy {
		t.Fatal("system client scan should not refresh before the base interval")
	}

	updated, _ = m.handleTick(base.Add(systemClientRefreshInterval))
	if !updated.(model).systemScanBusy {
		t.Fatal("system client scan should refresh at the base interval")
	}
}

func TestSystemClientRefreshInterval_SlowsWhileUnfocused(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.systemScanBusy = false
	m.systemClientsAt = base

	updated, _ := m.Update(tea.BlurMsg{})
	m = updated.(model)
	if m.terminalFocused {
		t.Fatal("blur should mark terminal unfocused")
	}

	updated, _ = m.handleTick(base.Add(systemClientRefreshInterval))
	if updated.(model).systemScanBusy {
		t.Fatal("system client scan should not refresh at the focused interval while unfocused")
	}

	updated, _ = m.handleTick(base.Add(systemClientUnfocusedRefreshInterval))
	if !updated.(model).systemScanBusy {
		t.Fatal("system client scan should refresh at the unfocused interval")
	}
}

func TestSystemClientRefreshInterval_ResumesAfterFocus(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.systemScanBusy = false
	m.systemClientsAt = base

	updated, _ := m.Update(tea.BlurMsg{})
	m = updated.(model)
	updated, _ = m.Update(tea.FocusMsg{})
	m = updated.(model)
	if !m.terminalFocused {
		t.Fatal("focus should mark terminal focused")
	}

	updated, _ = m.handleTick(base.Add(systemClientRefreshInterval))
	if !updated.(model).systemScanBusy {
		t.Fatal("system client scan should resume at the focused interval")
	}
}

func TestSystemClientRefreshInterval_DelaysAfterKeypress(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.systemScanBusy = false
	m.systemClientsAt = base
	m.noteKeyActivity(base.Add(systemClientRefreshInterval))

	updated, _ := m.handleTick(base.Add(systemClientRefreshInterval + systemClientKeyIdleDelay - time.Second))
	if updated.(model).systemScanBusy {
		t.Fatal("system client scan should be delayed while keyboard input is recent")
	}

	updated, _ = m.handleTick(base.Add(systemClientRefreshInterval + systemClientKeyIdleDelay))
	if !updated.(model).systemScanBusy {
		t.Fatal("system client scan should resume after idle delay")
	}
}

func TestSystemClientRefreshInterval_BusyBlocksOverlap(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.systemScanBusy = true
	m.systemClientsAt = base

	updated, _ := m.handleTick(base.Add(10 * systemClientRefreshInterval))
	if !updated.(model).systemScanBusy {
		t.Fatal("busy scan should remain busy and never start an overlapping scan")
	}
}

func TestStartupInitDefersBackgroundSnapshots(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	if m.controlSnapshotBusy || m.systemScanBusy {
		t.Fatal("normal startup must defer discovery until routing is ready")
	}
	cmd := m.Init()
	if cmd == nil {
		t.Fatal("Init should return a command batch")
	}
	msg := cmd()
	batch, ok := msg.(tea.BatchMsg)
	if !ok {
		t.Fatalf("Init command = %T, want tea.BatchMsg", msg)
	}
	if got, want := len(batch), 3; got != want {
		t.Fatalf("Init batch command count = %d, want %d", got, want)
	}
}

func TestControlSnapshotRefreshInterval_GatedByTab(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.activeTab = tabDashboard
	m.systemClientsAt = base
	m.controlSnapshotBusy = false
	m.controlSnapshotAt = base

	// Off-tab + interval elapsed → must NOT fire (S4.3 gating; per-call ~10ms
	// native syscalls are wasted when the panel is invisible).
	updated, _ := m.handleTick(base.Add(controlSnapshotInterval))
	if updated.(model).controlSnapshotBusy {
		t.Fatal("control snapshot should NOT refresh when off Control tab")
	}

	// Switch to Control tab → next tick (interval elapsed) MUST fire.
	m.activeTab = tabControl
	updated, _ = m.handleTick(base.Add(controlSnapshotInterval))
	if !updated.(model).controlSnapshotBusy {
		t.Fatal("control snapshot should refresh once Control tab is active")
	}
}

func TestControlSnapshotRefreshInterval_ColdStartFiresAnyTab(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.activeTab = tabConflicts
	m.systemClientsAt = base
	m.controlSnapshotBusy = false
	// controlSnapshotAt zero ⇒ cold start; should fire even from non-Control
	// tab so the doctor/conflict panels warm up before user navigation.

	updated, _ := m.handleTick(base)
	if !updated.(model).controlSnapshotBusy {
		t.Fatal("cold-start control snapshot should fire on any tab")
	}
}

func TestControlSnapshotRefreshInterval_StopsWhileUnfocused(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.systemClientsAt = base
	m.controlSnapshotBusy = false
	m.controlSnapshotAt = base

	updated, _ := m.Update(tea.BlurMsg{})
	m = updated.(model)
	if m.terminalFocused {
		t.Fatal("blur should mark terminal unfocused")
	}

	updated, _ = m.handleTick(base.Add(controlSnapshotInterval))
	if updated.(model).controlSnapshotBusy {
		t.Fatal("control snapshot should not refresh while unfocused")
	}
}

func TestControlSnapshotRefreshInterval_ResumesAfterFocus(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.activeTab = tabControl
	m.systemClientsAt = base
	m.controlSnapshotBusy = false
	m.controlSnapshotAt = base

	updated, _ := m.Update(tea.BlurMsg{})
	m = updated.(model)
	updated, _ = m.Update(tea.FocusMsg{})
	m = updated.(model)
	if !m.terminalFocused {
		t.Fatal("focus should mark terminal focused")
	}

	updated, _ = m.handleTick(base.Add(controlSnapshotInterval))
	if !updated.(model).controlSnapshotBusy {
		t.Fatal("control snapshot should resume when focused")
	}
}

func TestControlSnapshotRefreshInterval_DelaysAfterKeypress(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.activeTab = tabControl
	m.systemClientsAt = base
	m.controlSnapshotBusy = false
	m.controlSnapshotAt = base
	m.noteKeyActivity(base.Add(controlSnapshotInterval))

	updated, _ := m.handleTick(base.Add(controlSnapshotInterval + systemClientKeyIdleDelay - time.Second))
	if updated.(model).controlSnapshotBusy {
		t.Fatal("control snapshot should be delayed while keyboard input is recent")
	}

	updated, _ = m.handleTick(base.Add(controlSnapshotInterval + systemClientKeyIdleDelay))
	if !updated.(model).controlSnapshotBusy {
		t.Fatal("control snapshot should resume after idle delay")
	}
}

func TestControlSnapshotRefreshInterval_BusyBlocksOverlap(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)
	m := newModel(10, make(chan events.Command, 4))
	m.controlSnapshotBusy = true
	m.controlSnapshotAt = base

	if m.shouldStartControlSnapshotScan(base.Add(10 * controlSnapshotInterval)) {
		t.Fatal("busy control snapshot should never start an overlapping scan")
	}
}

func TestControlSnapshotManualRefreshStartsWhenIdleOnControlTab(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.activeTab = tabControl
	m.controlSnapshotBusy = false

	updated, cmd := m.Update(keyMsgFor("ctrl+s"))
	nm := updated.(model)
	if !nm.controlSnapshotBusy {
		t.Fatal("manual control snapshot refresh should mark scan busy")
	}
	if cmd == nil {
		t.Fatal("manual control snapshot refresh should return a refresh command")
	}
}

func TestSystemClientManualRefreshStartsWhenIdle(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.systemScanBusy = false

	updated, cmd := m.Update(keyMsgFor("ctrl+s"))
	nm := updated.(model)
	if !nm.systemScanBusy {
		t.Fatal("manual discovery refresh should mark scan busy")
	}
	if cmd == nil {
		t.Fatal("manual discovery refresh should return a refresh command")
	}
}

func TestSystemClientMessageRecordsDiscoveryDuration(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	d := 123 * time.Millisecond
	at := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)

	updated, _ := m.Update(systemClientsMsg{at: at, duration: d})
	nm := updated.(model)
	if nm.systemScanBusy {
		t.Fatal("systemClientsMsg should clear scan busy")
	}
	if got := nm.perf.lastDiscoveryDuration; got != d {
		t.Fatalf("last discovery duration = %v, want %v", got, d)
	}
	if got := nm.perf.lastDiscoveryAt; !got.Equal(at) {
		t.Fatalf("last discovery at = %v, want %v", got, at)
	}
}

func TestFrameCache_ReusesAndInvalidates(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 120, 40

	_ = m.View()
	if got := m.frame.builds; got != 1 {
		t.Fatalf("frame builds after first View = %d, want 1", got)
	}
	_ = m.View()
	if got := m.frame.builds; got != 1 {
		t.Fatalf("frame cache should be reused, builds = %d", got)
	}

	updated, _ := m.Update(keyMsgFor("2"))
	m = updated.(model)
	_ = m.View()
	if got := m.frame.builds; got != 2 {
		t.Fatalf("frame cache should rebuild after key state change, builds = %d", got)
	}
}

func TestFrameCache_UnknownKeyDoesNotInvalidate(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 120, 40

	_ = m.View()
	builds := m.frame.builds
	updated, _ := m.Update(keyMsgFor("x"))
	m = updated.(model)
	_ = m.View()
	if got := m.frame.builds; got != builds {
		t.Fatalf("unknown key should reuse cached frame, builds = %d, want %d", got, builds)
	}
}

func TestPerfToggleShowsPanel(t *testing.T) {
	m := newModelWithProfiles(10, "corp", profileClientsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.width, m.height = 120, 40

	updated, _ := m.Update(keyMsgFor("f12"))
	m = updated.(model)
	if !m.perf.visible {
		t.Fatal("F12 should enable perf panel")
	}
	if out := m.renderString(); !strings.Contains(out, "UI perf") || !strings.Contains(out, "ui latency") {
		t.Fatalf("perf panel missing:\n%s", out)
	}
}

func TestView_RequestsTerminalFocusReports(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	if !m.View().ReportFocus {
		t.Fatal("view should request terminal focus reports")
	}
}

func TestHeader_RendersBuildLabelNextToTitle(t *testing.T) {
	restore := setUIBuildInfoForTest("5012", "2026-04-26T20:48:00+03:00")
	defer restore()

	m := newModel(10, make(chan events.Command, 4))
	out := m.renderHeader(120)
	if !strings.Contains(out, appTitle) || !strings.Contains(out, "build #5012, 26.04 20:48") {
		t.Fatalf("header should include title and build label, got:\n%s", out)
	}
}

func TestHeader_OmitsBuildLabelWhenNarrow(t *testing.T) {
	restore := setUIBuildInfoForTest("5012", "2026-04-26T20:48:00+03:00")
	defer restore()

	m := newModel(10, make(chan events.Command, 4))
	out := m.renderHeader(36)
	if !strings.Contains(out, appTitle) {
		t.Fatalf("header should keep title when narrow, got:\n%s", out)
	}
	if strings.Contains(out, "build #5012") {
		t.Fatalf("header should omit build label when narrow, got:\n%s", out)
	}
}

func TestHeaderRight_UsesAttentionSlotBeforeClock(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Frozen, At: time.Now()})

	out := m.renderHeaderRight(120, 12, 16)
	if strings.Contains(out, "attention:") || !strings.Contains(out, "v2rayn") || !strings.Contains(out, "frozen") {
		t.Fatalf("header attention missing:\n%s", out)
	}
}

func TestHeaderRight_IgnoresDoctorWhenNoUserAction(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.configFindings = []events.ConfigFinding{{
		Level:   cfgLevelError,
		Field:   "clients.karing.kind",
		Message: "disable Karing TUN",
		Client:  "karing",
	}}

	out := m.renderHeaderRight(120, 12, 16)
	if strings.Contains(out, "disable Karing TUN") {
		t.Fatalf("doctor finding should not occupy the user-action attention slot:\n%s", out)
	}
}

func TestHeaderRight_RendersOnlyTopAttentionAlias(t *testing.T) {
	rows := []ClientRow{
		{Name: "very-long-client-name", RunBy: "user", Type: "proxy", Port: 1001, Hint: strings.Repeat("very-long-action ", 20)},
		{Name: "second", RunBy: "user", Type: "proxy", Port: 1002, Hint: "second action"},
	}
	m := newModelWithClients(10, "p", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "very-long-client-name", Kind: events.Exited, At: time.Now()})
	m.applyEvent(events.Event{Client: "second", Kind: events.Exited, At: time.Now()})

	out := m.renderHeaderRight(160, 12, 16)
	if strings.Contains(out, "attention:") || !strings.Contains(out, "very-long-client-name") || !strings.Contains(out, "default route client unavailable") {
		t.Fatalf("header should render the primary attention item, got:\n%s", out)
	}
	if strings.Contains(out, "very-long-action") {
		t.Fatalf("header should render the short alias, not the full action text, got:\n%s", out)
	}
	if strings.Contains(out, "second action") {
		t.Fatalf("header should render only the top attention item, got:\n%s", out)
	}
	lines := m.actionsNeeded()
	if len(lines) == 0 || !strings.Contains(lines[0].text, "very-long-action") {
		t.Fatalf("full action text should remain available outside the header, got %+v", lines)
	}
}

func setUIBuildInfoForTest(number, stamp string) func() {
	prevNumber, prevTime := buildinfo.Number, buildinfo.Time
	buildinfo.Number, buildinfo.Time = number, stamp
	return func() {
		buildinfo.Number, buildinfo.Time = prevNumber, prevTime
	}
}

func TestStartupLoader_ShownUntilSingBoxRunning(t *testing.T) {
	m := newModelWithClients(10, "office", rowsFixture(), make(chan events.Command, 4))
	if got := chooseLoaderVariant(m.startupPhase); got != loaderVariantPlaneEngines {
		t.Fatalf("production loader variant = %v, want plane engine loader", got)
	}
	out := m.renderString()
	if !strings.Contains(out, "Starting sing-box, please wait...") {
		t.Fatalf("initial render should show startup loader, got:\n%s", out)
	}
	if !strings.Contains(out, "STARTUP") {
		t.Fatalf("startup loader should render the phase label, got:\n%s", out)
	}
	if !strings.Contains(out, "VPN PILOT") {
		t.Fatalf("startup loader should render the plane mark, got:\n%s", out)
	}
	if strings.Contains(out, "Sing-bos") || strings.Contains(out, "pease") {
		t.Fatalf("loader copy should not contain the old typo, got:\n%s", out)
	}

	m.applyEvent(events.Event{Kind: events.Running, PID: 123, At: time.Now()})
	if m.isLoading() {
		t.Fatal("startup loader should clear after sing-box Running")
	}
	if strings.Contains(m.renderString(), "Starting sing-box, please wait...") {
		t.Fatal("dashboard should replace startup loader after sing-box Running")
	}
}

func TestPlaneLoaderVariants_RenderArt(t *testing.T) {
	static := renderLoaderCard(96, loaderVariantPlane, loaderPhaseStartup, "*", "office")
	if !strings.Contains(static, "----o--(_)--o----") || !strings.Contains(static, "VPN PILOT") {
		t.Fatalf("static plane art missing:\n%s", static)
	}

	wide := renderLoaderCard(96, loaderVariantPlaneWide, loaderPhaseStartup, "*", "office")
	if !strings.Contains(wide, "x-==x=~~x~~~~(_/~/-\\~\\_)~~~~x~~=x==-x") || !strings.Contains(wide, "VPN  PILOT") {
		t.Fatalf("wide plane art missing:\n%s", wide)
	}

	engine := renderLoaderCard(96, loaderVariantPlaneEngines, loaderPhaseStartup, "*", "office")
	if !strings.Contains(engine, "----*--(_)--*----") || strings.Contains(engine, "----o--(_)--o----") {
		t.Fatalf("engine-loader plane art should replace engine o glyphs with spinner frames:\n%s", engine)
	}
}

func TestStartupLoader_FirstStartInitializationCopy(t *testing.T) {
	m := newModelWithClients(10, "", nil, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseFirstStartInit

	out := m.renderString()
	if !strings.Contains(out, "FIRST START CONFIG INITIALIZATION") {
		t.Fatalf("first-start loader title missing:\n%s", out)
	}
	if !strings.Contains(out, "Detecting VPN clients") {
		t.Fatalf("first-start loader primary copy missing:\n%s", out)
	}
}

func TestFirstStartWait_AsksUserToLaunchVPNClients(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModelWithClients(10, "", nil, cmdCh)
	m.firstStart = newFirstStartModel()
	m.systemScanBusy = true // ui.Run starts required first-install discovery.
	m.firstStart.setRows(m.systemClients, m.systemScanBusy)
	m.startupPhase = loaderPhaseRunning

	out := m.renderString()
	for _, want := range []string{"Первичный запуск", "Запустите и подключите", "Отметьте найденных клиентов", "scanning VPN clients", "Проверяю адаптеры"} {
		if !strings.Contains(out, want) {
			t.Fatalf("first-start wait copy missing %q:\n%s", want, out)
		}
	}

	updated, cmd := m.Update(keyMsgFor("enter"))
	if cmd == nil {
		t.Fatal("enter should return a first-start done command")
	}
	done := cmd()
	updated, cmd = updated.(model).Update(done)
	nm := updated.(model)
	if nm.firstStart != nil {
		t.Fatal("enter should leave the first-start wait screen")
	}
	if nm.startupPhase != loaderPhaseFirstStartInit {
		t.Fatalf("enter should switch to first-start loader, phase=%v", nm.startupPhase)
	}
	if cmd == nil {
		t.Fatal("enter should keep the spinner ticking while first-start init runs")
	}
	select {
	case got := <-cmdCh:
		if _, ok := got.(events.CmdContinueFirstStart); !ok {
			t.Fatalf("enter sent %T, want CmdContinueFirstStart", got)
		}
	default:
		t.Fatal("enter should send CmdContinueFirstStart")
	}
}

func TestFirstStartWait_DefaultSelectionSkipsOpenVPNDown(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModelWithClients(10, "", nil, cmdCh)
	m.startupPhase = loaderPhaseRunning
	m.systemClients = []systemClientRow{
		{Name: "Karing", Kind: config.KindKaring, Type: config.TypeProxy, Status: systemClientRunning, Signals: []string{"port 3067 karing.exe"}},
		{Name: "OpenVPN", Kind: config.KindOpenVPN, Type: config.TypeTunnel, Status: systemClientPresent, Signals: []string{"adapter OpenVPN TAP-Windows6 down"}},
	}
	m.firstStart = newFirstStartModel()
	m.firstStart.setRows(m.systemClients, m.systemScanBusy)
	m.firstStart.seedSelection()

	updated, cmd := m.Update(keyMsgFor("enter"))
	if cmd == nil {
		t.Fatal("enter should return a first-start done command")
	}
	updated, _ = updated.(model).Update(cmd())
	_ = updated.(model)

	select {
	case got := <-cmdCh:
		cmd, ok := got.(events.CmdContinueFirstStart)
		if !ok {
			t.Fatalf("enter sent %T, want CmdContinueFirstStart", got)
		}
		if len(cmd.SelectedClients) != 1 || cmd.SelectedClients[0] != "karing" {
			t.Fatalf("SelectedClients = %v, want [karing]", cmd.SelectedClients)
		}
	default:
		t.Fatal("enter should send CmdContinueFirstStart")
	}
}

func TestRuntimeDiscoveryAutoAddReloadsProfile(t *testing.T) {
	origAppend := autoAppendValidFn
	origSave := saveConfigFileFn
	defer func() {
		autoAppendValidFn = origAppend
		saveConfigFileFn = origSave
	}()

	autoAppendValidFn = func(cfg *config.Config, sys wizard.System) wizard.AutoInitSummary {
		ports := sys.ListeningPorts()
		if len(ports) != 1 || ports[0].Port != 3067 {
			t.Fatalf("auto-add did not receive snapshot ports: %+v", ports)
		}
		binaries := sys.FindBinaries()
		if binaries[discover.BinKaring].Path == "" {
			t.Fatalf("auto-add did not receive snapshot binaries: %+v", binaries)
		}
		return wizard.AutoAppendValidWithSystem(cfg, sys)
	}
	saveConfigFileFn = func(_ *config.Config, _ string) (string, error) {
		return "config.yaml.bak.test", nil
	}

	cmdCh := make(chan events.Command, 4)
	m := newModelWithProfiles(10, "default", map[string][]ClientRow{"default": {}}, cmdCh)
	m.cfg = &config.Config{}
	m.cfgPath = "config.yaml"
	m.autoLiveAdd = true
	m.startupPhase = loaderPhaseRunning

	snapshot := systemClientDiscoverySnapshot{
		ports: []discover.Port{{Port: 3067, PID: 42, ProcessName: "karing"}},
		binaries: map[string]discover.Binary{
			discover.BinKaring: {Kind: discover.BinKaring, Path: `C:\karing\karing.exe`},
		},
	}
	updated, _ := m.Update(systemClientsMsg{snapshot: snapshot, rows: snapshot.rows(m.cfg), at: time.Now()})
	nm := updated.(model)

	if len(nm.clients) != 0 {
		t.Fatalf("clients should wait for ProfileSwitched before local switch, got %+v", nm.clients)
	}
	if rows := nm.profileClients["default"]; len(rows) != 1 || rows[0].Name != "karing" {
		t.Fatalf("profileClients after auto-add = %+v, want karing staged for ProfileSwitched", rows)
	}
	if !nm.isLoading() {
		t.Fatal("runtime auto-add should show loading feedback until ProfileSwitched")
	}
	select {
	case cmd := <-cmdCh:
		reload, ok := cmd.(events.CmdReloadProfile)
		if !ok {
			t.Fatalf("command = %T, want CmdReloadProfile", cmd)
		}
		// B119: the orchestrator receives its own snapshot — equal to the
		// TUI's working copy but never the same pointer.
		if reload.Config == nil {
			t.Fatal("CmdReloadProfile must carry the saved config snapshot")
		}
		if reload.Config == nm.cfg {
			t.Fatal("CmdReloadProfile must carry a Clone, not the TUI's working copy")
		}
		if !reflect.DeepEqual(reload.Config, nm.cfg) {
			t.Fatal("CmdReloadProfile snapshot must equal the saved working copy")
		}
	default:
		t.Fatal("expected CmdReloadProfile after runtime auto-add")
	}
	nm.applyEvent(events.Event{Kind: events.ProfileSwitched, Profile: "default", At: time.Now()})
	if len(nm.clients) != 1 || nm.clients[0].Name != "karing" {
		t.Fatalf("clients after ProfileSwitched = %+v, want karing", nm.clients)
	}
}

func TestRuntimeDiscoveryWithFixedClients(t *testing.T) {
	m := newModelWithProfiles(10, "proxy", nil, make(chan events.Command, 1))
	m.cfg = &config.Config{Supervisor: config.Supervisor{FixedClients: true}}
	m.cfgPath = "config.yaml"
	m.autoLiveAdd = true
	m.startupPhase = loaderPhaseRunning
	original := autoAppendValidFn
	t.Cleanup(func() { autoAppendValidFn = original })
	autoAppendValidFn = func(*config.Config, wizard.System) wizard.AutoInitSummary {
		t.Fatal("runtime discovery must preserve a fixed client list")
		return wizard.AutoInitSummary{}
	}
	m.maybeAutoAddDiscoveredClients(systemClientDiscoverySnapshot{})
}

func TestRuntimeDiscoveryAutoAddUsesMessageSnapshot(t *testing.T) {
	origAppend := autoAppendValidFn
	origSave := saveConfigFileFn
	defer func() {
		autoAppendValidFn = origAppend
		saveConfigFileFn = origSave
	}()

	autoAppendValidFn = func(cfg *config.Config, sys wizard.System) wizard.AutoInitSummary {
		adapters := sys.Adapters()
		if len(adapters) != 1 || adapters[0].Name != "Cisco AnyConnect" {
			t.Fatalf("auto-add did not use systemClientsMsg adapters: %+v", adapters)
		}
		return wizard.AutoAppendValidWithSystem(cfg, sys)
	}
	saveConfigFileFn = func(_ *config.Config, _ string) (string, error) {
		return "", nil
	}

	cmdCh := make(chan events.Command, 4)
	m := newModelWithProfiles(10, "default", map[string][]ClientRow{"default": {}}, cmdCh)
	m.cfg = &config.Config{}
	m.cfgPath = "config.yaml"
	m.autoLiveAdd = true
	m.startupPhase = loaderPhaseRunning
	snapshot := systemClientDiscoverySnapshot{
		adapters: []discover.Adapter{{Name: "Cisco AnyConnect", Kind: discover.KindAnyConnect, Up: true}},
	}

	updated, _ := m.Update(systemClientsMsg{snapshot: snapshot, rows: snapshot.rows(m.cfg), at: time.Now()})
	nm := updated.(model)

	if len(nm.clients) != 0 {
		t.Fatalf("clients should wait for ProfileSwitched before local switch, got %+v", nm.clients)
	}
	if rows := nm.profileClients["default"]; len(rows) != 1 || rows[0].Name != "anyconnect" {
		t.Fatalf("profileClients after snapshot auto-add = %+v, want anyconnect staged for ProfileSwitched", rows)
	}
}

func TestQuit_ShowsShutdownLoaderAndSendsCommand(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModelWithClients(10, "office", rowsFixture(), cmdCh)
	m.startupPhase = loaderPhaseRunning

	updated, cmd := m.Update(keyMsgFor("q"))
	nm := updated.(model)
	if !nm.exiting {
		t.Fatal("quit should put the TUI into exiting state")
	}
	if cmd == nil {
		t.Fatal("quit should keep the spinner ticking while shutdown runs")
	}
	select {
	case got := <-cmdCh:
		if _, ok := got.(events.CmdShutdown); !ok {
			t.Fatalf("quit sent %T, want CmdShutdown", got)
		}
	default:
		t.Fatal("quit should send CmdShutdown")
	}
	if !strings.Contains(nm.renderString(), "Shutting down sing-box, please wait...") {
		t.Fatalf("shutdown loader missing:\n%s", nm.renderString())
	}
}

func TestShutdownEventQuitsTUI(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	updated, cmd := m.Update(eventMsg(events.Event{Kind: events.Shutdown, At: time.Now()}))
	nm := updated.(model)
	if cmd == nil {
		t.Fatal("Shutdown event should return a quit command")
	}
	if nm.isLoading() {
		t.Fatal("Shutdown event should clear startup loader")
	}
}

// ---- renderStatus ----

func TestRenderStatus_ContainsState(t *testing.T) {
	cases := []struct {
		kind events.Kind
		want string
	}{
		{events.Running, "running"},
		{events.Frozen, "frozen"},
		{events.Restarting, "restarting"},
		{events.Starting, "starting"},
	}
	for _, tc := range cases {
		m := newModel(10, make(chan events.Command, 4))
		m.applyEvent(events.Event{Kind: tc.kind, At: time.Now()})
		// renderStatus uses lipgloss styles with ANSI codes; strip those by checking Contains.
		got := m.renderStatus()
		// The state string may be wrapped in ANSI, so look for the plain word.
		if !strings.Contains(got, tc.want) {
			t.Errorf("renderStatus() for %v does not contain %q\ngot: %q", tc.kind, tc.want, got)
		}
	}
}

func TestRenderStatus_ShowsPID(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.Running, PID: 12345, At: time.Now()})
	got := m.renderStatus()
	if !strings.Contains(got, "12345") {
		t.Errorf("renderStatus() should contain PID 12345, got: %q", got)
	}
}

func TestRenderStatus_ShowsActiveProfile(t *testing.T) {
	m := newModelWithClients(10, "home", nil, make(chan events.Command, 4))
	got := m.renderStatus()
	if !strings.Contains(got, "home") {
		t.Errorf("renderStatus() should include active profile name, got: %q", got)
	}
}

// ---- spinner ----

func TestSpinner_ActiveDuringStarting(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	if !m.spinnerActive {
		t.Fatal("spinnerActive should be true at construction (initial state is Starting)")
	}
	// Replace ● with a visible non-dot so we can assert substitution happened.
	// The spinner produces a non-"●" frame character at any point in its animation.
	got := m.renderStatus()
	if strings.Contains(got, "●") {
		t.Errorf("renderStatus should not contain '●' while spinner is active, got: %q", got)
	}
}

func TestSpinner_ProductionDefaultIsUnicodeDot(t *testing.T) {
	orig := currentTerminalDiagnostics
	defer func() { currentTerminalDiagnostics = orig }()
	currentTerminalDiagnostics = TerminalDiagnostics{}
	t.Setenv("WATCHDOG_TUI_SPINNER", "")

	spin := newSingBoxSpinner()
	if len(spin.Spinner.Frames) != len(spinner.Dot.Frames) || spin.Spinner.Frames[0] != spinner.Dot.Frames[0] {
		t.Fatalf("production default spinner = %+v, want Unicode Dot", spin.Spinner.Frames)
	}
}

func TestSpinner_AutoSelectionUsesUnicodeWhenConsoleIsOK(t *testing.T) {
	diag := TerminalDiagnostics{Prepared: true, OutputCPAfter: utf8CodePage}
	if got := selectSpinnerVariant("auto", diag); got != spinnerVariantUnicode {
		t.Fatalf("auto spinner with UTF-8 console = %v, want unicode", got)
	}
}

func TestSpinner_AutoSelectionFallsBackWhenConsoleUnsupported(t *testing.T) {
	diag := TerminalDiagnostics{Prepared: true, OutputCPAfter: 866, SetOutputErr: "failed"}
	if got := selectSpinnerVariant("", diag); got != spinnerVariantASCII {
		t.Fatalf("auto spinner with unsupported console = %v, want ascii", got)
	}
}

func TestSpinner_AutoSelectionFallsBackWhenClassicConsoleFontUnsupported(t *testing.T) {
	diag := TerminalDiagnostics{Prepared: true, OutputCPAfter: utf8CodePage, SetFontErr: "font failed"}
	if got := selectSpinnerVariant("", diag); got != spinnerVariantASCII {
		t.Fatalf("auto spinner with classic console font failure = %v, want ascii", got)
	}
}

func TestSpinner_EnvOverrideForcesVariant(t *testing.T) {
	badConsole := TerminalDiagnostics{Prepared: true, OutputCPAfter: 866, SetOutputErr: "failed"}
	if got := selectSpinnerVariant("unicode", badConsole); got != spinnerVariantUnicode {
		t.Fatalf("unicode override = %v, want unicode", got)
	}
	goodConsole := TerminalDiagnostics{Prepared: true, OutputCPAfter: utf8CodePage}
	if got := selectSpinnerVariant("ascii", goodConsole); got != spinnerVariantASCII {
		t.Fatalf("ascii override = %v, want ascii", got)
	}
}

func TestSpinner_ActiveWhileStartupLoaderIsVisible(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.state = events.Running
	m.spinnerActive = false
	m.startupPhase = loaderPhaseStartup

	if !m.shouldAnimateStack() {
		t.Fatal("startup loader should keep spinner animation active even if runtime state changed")
	}
	updated, cmd := m.updateSpinner(spinner.TickMsg{})
	nm := updated.(model)
	if !nm.spinnerActive {
		t.Fatal("spinner should stay active while startup loader is visible")
	}
	if cmd == nil {
		t.Fatal("spinner should schedule another tick while startup loader is visible")
	}
}

func TestSpinner_StopsAfterRunning(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.Running, PID: 123, At: time.Now()})
	if m.spinnerActive {
		t.Error("spinnerActive should be false after Running event")
	}
	got := m.renderStatus()
	if !strings.Contains(got, "●") {
		t.Errorf("renderStatus should contain static '●' after Running, got: %q", got)
	}
}

func TestSpinner_ReactivatesOnRestarting(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.Running, PID: 1, At: time.Now()})
	if m.spinnerActive {
		t.Fatal("spinnerActive should be false after Running")
	}
	m.applyEvent(events.Event{Kind: events.Restarting, At: time.Now()})
	if !m.spinnerActive {
		t.Error("spinnerActive should be true again after Restarting event")
	}
}

func TestSpinner_ActiveForFrozen(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.Frozen, At: time.Now()})
	if !m.spinnerActive {
		t.Error("spinnerActive should be true on Frozen so the frozen card can animate")
	}
}

// ---- multi-client rendering ----

func rowsFixture() []ClientRow {
	return []ClientRow{
		{Name: "ac-corp", RunBy: "attach", Type: "tunnel", Adapter: "Cisco AnyConnect", Hint: "launch AnyConnect"},
		{Name: "ov-home", RunBy: "attach", Type: "tunnel", Adapter: "OV-Home"},
		{Name: "v2rayn", RunBy: "attach", Type: "proxy", Port: 10808},
	}
}

func actionNames(lines []actionLine) []string {
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		out = append(out, line.name)
	}
	return out
}

func TestRenderClients_ListsEveryConfiguredRow(t *testing.T) {
	m := newModelWithClients(10, "corp-full", rowsFixture(), make(chan events.Command, 4))
	got := m.renderClients()
	for _, want := range []string{"ac-corp", "ov-home", "v2rayn"} {
		if !strings.Contains(got, want) {
			t.Errorf("renderClients() missing %q; got:\n%s", want, got)
		}
	}
}

func TestActionsNeeded_ExcludesHealthyIncludesDown(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	// ac-corp Running (healthy), ov-home Exited (action needed), v2rayn Frozen (red).
	m.applyEvent(events.Event{Client: "ac-corp", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "ov-home", Kind: events.Exited, At: time.Now()})
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Frozen, At: time.Now()})

	lines := m.actionsNeeded()
	if len(lines) != 2 {
		t.Fatalf("actionsNeeded len = %d, want 2 (ov-home + v2rayn)", len(lines))
	}
	byName := map[string]actionLine{}
	for _, l := range lines {
		byName[l.name] = l
	}
	if _, ok := byName["ac-corp"]; ok {
		t.Error("healthy ac-corp should not appear in actionsNeeded")
	}
	if v, ok := byName["v2rayn"]; !ok || !v.frozen {
		t.Errorf("v2rayn should be present and frozen=true, got %+v", v)
	}
	if v, ok := byName["ov-home"]; !ok || v.frozen {
		t.Errorf("ov-home should be present and frozen=false, got %+v", v)
	}
	if got := actionNames(lines); len(got) < 1 || got[0] != "v2rayn" {
		t.Fatalf("frozen client should rank above down client, got %v", got)
	}
}

func TestAttentionQueue_ConfigErrorRanksAboveClientActions(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	// Force the dashboard phase so applyEvent does not also push a loader-only
	// startup alert; startup alerts outrank ownerAttention by design and are
	// only intended for the loading screen surface.
	m.startupPhase = loaderPhaseRunning
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Frozen, At: time.Now()})
	m.applyEvent(events.Event{Kind: events.ConfigError, ConfigErrMsg: "nope", At: time.Now()})

	item, ok := m.primaryAttention()
	if !ok || item.target != "sing-box" || item.level != cfgLevelError {
		t.Fatalf("ConfigError should be primary attention, got %+v ok=%t", item, ok)
	}
	if item.alias != "sing-box: fix config.yaml in Advanced Wizard [w]" {
		t.Fatalf("ConfigError alias = %q, want config wizard alias", item.alias)
	}
}

func TestAttentionQueue_BinaryConfigErrorGetsBinaryAlias(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.applyEvent(events.Event{Kind: events.ConfigError, ConfigErrMsg: "sing-box.exe not found", At: time.Now()})

	item, ok := m.primaryAttention()
	if !ok || item.alias != "sing-box: install sing-box.exe or fix singbox.path" {
		t.Fatalf("binary ConfigError alias = %+v ok=%t, want binary install alias", item, ok)
	}
}

// TestApplyEvent_ConfigErrorDuringStartup_KeepsLoaderAndShowsAlert verifies
// that a fast-fail config error received while the UI is still on the
// loading screen pins the loader phase in place and surfaces a dedicated
// startup alert (so the user sees the actual reason instead of being dumped
// into a half-empty dashboard).
func TestApplyEvent_ConfigErrorDuringStartup_KeepsLoaderAndShowsAlert(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseStartup
	m.applyEvent(events.Event{Kind: events.ConfigError, ConfigErrMsg: "FATAL legacy DNS deprecated", At: time.Now()})

	if m.startupPhase != loaderPhaseStartup {
		t.Fatalf("startupPhase = %v, want loaderPhaseStartup (loader should stay)", m.startupPhase)
	}
	if m.configErrMsg != "FATAL legacy DNS deprecated" {
		t.Fatalf("configErrMsg = %q, want propagated", m.configErrMsg)
	}
	found := false
	for _, a := range m.startupAlerts {
		if a.Title == configErrorStartupAlertTitle && a.Error {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("startupAlerts missing config-error entry: %#v", m.startupAlerts)
	}
}

func TestApplyEvent_RunningClearsConfigErrorStartupAlert(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseStartup
	m.applyEvent(events.Event{Kind: events.ConfigError, ConfigErrMsg: "boom", At: time.Now()})
	m.applyEvent(events.Event{Kind: events.Running, At: time.Now()})

	for _, a := range m.startupAlerts {
		if a.Title == configErrorStartupAlertTitle {
			t.Fatalf("config-error alert should be cleared after Running, still present: %#v", a)
		}
	}
}

func TestAttentionQueue_RuntimeAlertBecomesAction(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	for _, r := range rowsFixture() {
		m.applyEvent(events.Event{Client: r.Name, Kind: events.Running, At: time.Now()})
	}
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "runtime.singbox.dns",
			Message:    "DNS is timing out",
			Suggestion: "check DNS policy",
		},
	})

	lines := m.actionsNeeded()
	if len(lines) != 1 || lines[0].name != "sing-box" || !strings.Contains(lines[0].text, "check DNS policy") {
		t.Fatalf("runtime alert should become a sing-box action, got %+v", lines)
	}
	item, ok := m.primaryAttention()
	if !ok || item.target != "sing-box" {
		t.Fatalf("runtime alert should drive primary attention, got %+v ok=%t", item, ok)
	}
	if item.alias != "sing-box: DNS path fails after Pilot" {
		t.Fatalf("DNS runtime alert alias = %q, want DNS alias", item.alias)
	}
}

func TestAttentionQueue_PreRoutingFindingBecomesAction(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	for _, r := range rowsFixture() {
		m.applyEvent(events.Event{Client: r.Name, Kind: events.Running, At: time.Now()})
	}
	m.configFindings = []events.ConfigFinding{{
		Level:      cfgLevelWarn,
		Field:      "routing.preflight.openvpn_bootstrap",
		Client:     "ov-home",
		Message:    "OpenVPN remote 203.0.113.35 should go direct",
		Suggestion: "add direct bootstrap rule before Routing Setup Master",
	}}

	lines := m.actionsNeeded()
	if len(lines) != 1 || lines[0].name != "ov-home" || !strings.Contains(lines[0].text, "direct bootstrap") {
		t.Fatalf("pre-routing finding should become an action, got %+v", lines)
	}
	item, ok := m.primaryAttention()
	if !ok || item.alias != "OpenVPN: add direct bootstrap before Routing Master" {
		t.Fatalf("pre-routing finding should drive primary attention, got %+v ok=%t", item, ok)
	}
}

func TestApplyEvent_RuntimeInstabilityStartsStabilizingBadge(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	now := time.Now()
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		At:   now,
		RuntimeAlert: events.ConfigFinding{
			Level:   cfgLevelWarn,
			Field:   "runtime.client.v2rayn.proxy_transport",
			Client:  "v2rayn",
			Message: "proxy transport unstable",
		},
	})
	label, ok := m.stabilizationLabel(now)
	if !ok || label != "stabilizing 3s" {
		t.Fatalf("stabilization label = %q ok=%t", label, ok)
	}
	if _, ok := m.stabilizationLabel(now.Add(4 * time.Second)); ok {
		t.Fatal("stabilization should expire after the 3s window")
	}
	if !strings.Contains(m.renderStatus(), "stabilizing") {
		t.Fatalf("renderStatus should show stabilization badge: %q", m.renderStatus())
	}
}

func TestAttentionQueue_KaringRuntimeAlertTargetsClient(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "karing", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "clients.karing.kind",
			Client:     "karing",
			Message:    `karing: proxy client with active TUN adapter "Karing TUN Network Adapter"`,
			Suggestion: "Выключите TUN в Karing: Settings -> TUN -> Off; оставьте Port / Rule-based proxy 3067 включённым.",
		},
	})

	lines := m.actionsNeeded()
	if len(lines) != 1 || lines[0].name != "karing" || !strings.Contains(lines[0].text, "Выключите TUN в Karing") {
		t.Fatalf("Karing runtime alert should become a karing action, got %+v", lines)
	}
	item, ok := m.primaryAttention()
	if !ok || item.target != "karing" || !strings.Contains(item.text, "Settings -> TUN -> Off") {
		t.Fatalf("Karing runtime alert should drive primary attention, got %+v ok=%t", item, ok)
	}
	if item.alias != "karing: turn off TUN; keep proxy ON" {
		t.Fatalf("Karing runtime alert alias = %q, want TUN alias", item.alias)
	}
}

func TestAttentionQueue_DNSOwnerRuntimeAlertTargetsClient(t *testing.T) {
	rows := []ClientRow{{
		Name:  "v2rayn",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "v2rayn",
		Port:  10808,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "dns.owner",
			Client:     "v2rayn",
			Message:    "DNS path: v2rayN DNS ACTIVE outside Pilot",
			Suggestion: "Turn off v2rayN TUN mode and DNS. Keep v2rayN system proxy ON.",
		},
	})

	lines := m.actionsNeeded()
	if len(lines) != 1 || lines[0].name != "v2rayn" || !strings.Contains(lines[0].text, "Turn off v2rayN TUN mode and DNS") {
		t.Fatalf("DNS owner runtime alert should become a v2rayn action, got %+v", lines)
	}
	item, ok := m.primaryAttention()
	if !ok || item.alias != "v2rayn: turn off TUN/DNS; keep proxy ON" {
		t.Fatalf("DNS owner alias = %+v ok=%t", item, ok)
	}
}

func TestAttentionQueue_RuntimeAlertClearRemovesMatchingAction(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "karing", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "clients.karing.kind",
			Client:     "karing",
			Message:    `karing: proxy client with active TUN adapter "Karing TUN Network Adapter"`,
			Suggestion: "Выключите TUN в Karing: Settings -> TUN -> Off.",
		},
	})
	if got := actionNames(m.actionsNeeded()); len(got) != 1 || got[0] != "karing" {
		t.Fatalf("expected Karing action before clear, got %v", got)
	}

	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:   cfgLevelInfo,
			Field:   "clients.karing.kind",
			Client:  "karing",
			Message: "karing client-side TUN warning cleared",
		},
	})

	if got := actionNames(m.actionsNeeded()); len(got) != 0 {
		t.Fatalf("RuntimeAlert Level 0 should clear matching action, got %v", got)
	}
	if item, ok := m.primaryAttention(); ok {
		t.Fatalf("primary attention should clear, got %+v", item)
	}
}

func TestAttentionQueue_LegacyOwnershipClearRemovesRouteAction(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "karing", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "routes.default",
			Client:     "karing",
			Message:    `default route is currently owned by "Karing TUN Network Adapter", not the configured sing-box TUN`,
			Suggestion: "Turn off Karing TUN mode. Keep Karing system proxy ON.",
		},
	})
	if got := actionNames(m.actionsNeeded()); len(got) != 1 || got[0] != "karing" {
		t.Fatalf("expected route ownership action before clear, got %v", got)
	}

	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:   cfgLevelInfo,
			Field:   "runtime.ownership",
			Message: "sing-box default route ownership conflict cleared",
		},
	})

	if got := actionNames(m.actionsNeeded()); len(got) != 0 {
		t.Fatalf("legacy ownership clear should remove route action, got %v", got)
	}
}

func TestAttentionQueue_EgressAuditClearRemovesAction(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "karing", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "security.egress_audit.clients.karing",
			Client:     "karing",
			Message:    "unknown outbound endpoint 203.0.113.20:443",
			Suggestion: "review these learned endpoint(s)",
		},
	})
	if got := actionNames(m.actionsNeeded()); len(got) != 1 || got[0] != "karing" {
		t.Fatalf("expected egress action before clear, got %v", got)
	}

	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:   cfgLevelInfo,
			Field:   "security.egress_audit.clients.karing",
			Client:  "karing",
			Message: "karing egress audit warning cleared",
		},
	})

	if got := actionNames(m.actionsNeeded()); len(got) != 0 {
		t.Fatalf("egress clear should remove action, got %v", got)
	}
}

// leakwatch raises door findings with the door's client and clears them by
// Field. A clear that names the Field but no Client must still remove the
// client-scoped alert: the Field is the finding's identity, the Client only
// says whose card it belongs on (2026-09-27: an evict finding sat in Actions
// needed for 14 hours after its clear had been sent).
func TestAttentionQueue_ClearWithoutClientRemovesClientScopedAlert(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "karing", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "runtime.leak.evict.3065.karing.exe.19864",
			Client:     "karing",
			Message:    "cannot evict karing (pid 19864): closing a connection needs an elevated pilot",
			Suggestion: "start the pilot via bin\\start.ps1 (self-elevating)",
		},
	})
	if got := actionNames(m.actionsNeeded()); len(got) != 1 || got[0] != "karing" {
		t.Fatalf("expected the leak action before clear, got %v", got)
	}

	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelInfo,
			Field:      "runtime.leak.evict.3065.karing.exe.19864",
			Message:    "that process is off the underlay port, so there is nothing left to evict",
			Suggestion: "no action needed",
		},
	})

	if got := actionNames(m.actionsNeeded()); len(got) != 0 {
		t.Fatalf("a clear naming the Field must remove the alert without repeating the Client, got %v", got)
	}
	if item, ok := m.primaryAttention(); ok {
		t.Fatalf("primary attention should clear, got %+v", item)
	}
}

func TestAttentionQueue_DefaultProxyDownOutranksGenericDNSAlert(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.cfg = &config.Config{Routing: config.Routing{Default: "via:karing"}}
	m.applyEvent(events.Event{Client: "karing", Kind: events.ClientUnavailable, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "runtime.singbox.dns",
			Message:    "DNS is timing out",
			Suggestion: "check DNS policy",
		},
	})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "runtime.client.karing.proxy_down",
			Client:     "karing",
			Message:    "Karing proxy port 3067 is unavailable",
			Suggestion: "Karing proxy port 3067 is not reachable; enable Karing proxy/system-proxy/rule-based port and keep TUN off",
		},
	})

	lines := m.actionsNeeded()
	if len(lines) < 2 || lines[0].name != "karing" {
		t.Fatalf("proxy-down action should rank above generic DNS alert, got %+v", lines)
	}
	if !strings.Contains(lines[0].text, "proxy port 3067 is not reachable") {
		t.Fatalf("proxy-down action text = %q", lines[0].text)
	}
	item, ok := m.primaryAttention()
	if !ok || item.target != "karing" {
		t.Fatalf("proxy-down alert should drive primary attention, got %+v ok=%t", item, ok)
	}
	if item.alias != "karing: proxy port unavailable" {
		t.Fatalf("proxy-down alias = %q", item.alias)
	}
}

func TestAttentionQueue_IgnoresProxyDownAlertWhileClientHealthy(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "karing", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "runtime.client.karing.proxy_down",
			Client:     "karing",
			Message:    "Karing proxy port 3067 is unavailable",
			Suggestion: "Karing proxy port 3067 is not reachable",
		},
	})

	if got := actionNames(m.actionsNeeded()); len(got) != 0 {
		t.Fatalf("healthy client should ignore transient proxy_down alert, got %v", got)
	}
}

func TestAttentionQueue_ClearsProxyDownAlertOnClientRunning(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "karing", Kind: events.ClientUnavailable, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "runtime.client.karing.proxy_down",
			Client:     "karing",
			Message:    "Karing proxy port 3067 is unavailable",
			Suggestion: "Karing proxy port 3067 is not reachable",
		},
	})
	if got := actionNames(m.actionsNeeded()); len(got) == 0 || got[0] != "karing" {
		t.Fatalf("expected proxy_down action before recovery, got %v", got)
	}

	m.applyEvent(events.Event{Client: "karing", Kind: events.Running, At: time.Now()})

	if got := actionNames(m.actionsNeeded()); len(got) != 0 {
		t.Fatalf("proxy_down action should clear on client Running, got %v", got)
	}
}

func TestAttentionQueue_ProxyTransportTargetsClientAndClearsOnRunning(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "karing", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "runtime.client.karing.proxy_transport",
			Client:     "karing",
			Message:    "Karing proxy transport closed DNS traffic",
			Suggestion: "Karing proxy transport is closing DNS requests",
		},
	})

	item, ok := m.primaryAttention()
	if !ok || item.target != "karing" || item.alias != "karing: proxy transport unstable" {
		t.Fatalf("proxy_transport should target karing attention, got %+v ok=%t", item, ok)
	}

	m.applyEvent(events.Event{Client: "karing", Kind: events.Running, At: time.Now()})
	if got := actionNames(m.actionsNeeded()); len(got) != 0 {
		t.Fatalf("proxy_transport action should clear on client Running, got %v", got)
	}
}

func TestAttentionQueue_RouteOwnershipOutranksProxyDown(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.cfg = &config.Config{Routing: config.Routing{Default: "via:karing"}}
	m.applyEvent(events.Event{Client: "karing", Kind: events.ClientUnavailable, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "runtime.client.karing.proxy_down",
			Client:     "karing",
			Message:    "Karing proxy port 3067 is unavailable",
			Suggestion: "Karing proxy port 3067 is not reachable",
		},
	})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "routes.default",
			Client:     "karing",
			Message:    `default route is currently owned by "Karing TUN Network Adapter", not the configured sing-box TUN`,
			Suggestion: "Turn off Karing TUN mode. Keep Karing system proxy ON.",
		},
	})

	lines := m.actionsNeeded()
	if len(lines) < 2 || lines[0].name != "karing" || !strings.Contains(lines[0].text, "Turn off Karing TUN mode") {
		t.Fatalf("route ownership should outrank proxy-down action, got %+v", lines)
	}
	item, ok := m.primaryAttention()
	if !ok || item.alias != "karing: turn off TUN; keep proxy ON" {
		t.Fatalf("route ownership alias should point at Karing TUN, got %+v ok=%t", item, ok)
	}
}

func TestAttentionQueue_DefaultRouteClientRanksAboveUnrelatedClient(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.cfg = &config.Config{Routing: config.Routing{Default: "via:v2rayn"}}
	m.applyEvent(events.Event{Client: "ov-home", Kind: events.Exited, At: time.Now()})
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Exited, At: time.Now()})

	if got := actionNames(m.actionsNeeded()); len(got) < 1 || got[0] != "v2rayn" {
		t.Fatalf("default-route client should rank first, got %v", got)
	}
}

func TestAttentionQueue_UserDownRanksAboveNonFrozenManagedClient(t *testing.T) {
	rows := []ClientRow{
		{Name: "managed", RunBy: "master", Type: "proxy", Port: 12000},
		{Name: "native", RunBy: "user", Type: "proxy", Port: 10808},
	}
	m := newModelWithClients(10, "p", rows, make(chan events.Command, 4))
	m.cfg = &config.Config{Routing: config.Routing{Default: "direct"}}
	m.applyEvent(events.Event{Client: "managed", Kind: events.Exited, At: time.Now()})
	m.applyEvent(events.Event{Client: "native", Kind: events.Exited, At: time.Now()})

	if got := actionNames(m.actionsNeeded()); len(got) < 1 || got[0] != "native" {
		t.Fatalf("user-owned down client should rank above non-frozen managed client, got %v", got)
	}
}

func TestAttentionQueue_EqualPriorityPreservesProfileOrder(t *testing.T) {
	rows := []ClientRow{
		{Name: "first", RunBy: "user", Type: "proxy", Port: 1001},
		{Name: "second", RunBy: "user", Type: "proxy", Port: 1002},
	}
	m := newModelWithClients(10, "p", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "second", Kind: events.Exited, At: time.Now()})
	m.applyEvent(events.Event{Client: "first", Kind: events.Exited, At: time.Now()})

	if got := actionNames(m.actionsNeeded()); len(got) < 2 || got[0] != "first" || got[1] != "second" {
		t.Fatalf("equal priority should preserve active profile order, got %v", got)
	}
}

func TestAttentionQueue_AliasesStayWithinHeaderLimit(t *testing.T) {
	rows := []ClientRow{
		{Name: "very-long-client-name", RunBy: "user", Type: "proxy", Port: 1001},
		{Name: "another-long-client-name", RunBy: "user", Type: "proxy", Port: 1002},
	}
	m := newModelWithClients(10, "p", rows, make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "very-long-client-name", Kind: events.Frozen, At: time.Now()})
	m.applyEvent(events.Event{Client: "another-long-client-name", Kind: events.Exited, At: time.Now()})

	for _, item := range m.attentionQueue() {
		if item.alias == "" {
			t.Fatalf("attention item has empty alias: %+v", item)
		}
		if runeLen(item.alias) > attentionAliasMax {
			t.Fatalf("attention alias %q is longer than %d", item.alias, attentionAliasMax)
		}
	}
}

func TestAttentionAliasMapEntriesStayWithinHeaderLimit(t *testing.T) {
	for key, alias := range attentionAliasText {
		if strings.Contains(alias, "%s") {
			alias = fmt.Sprintf(alias, "client-name")
		}
		alias = normalizeAttentionAlias(alias)
		if alias == "" {
			t.Fatalf("attention alias map contains empty alias for %s", key)
		}
		if runeLen(alias) > attentionAliasMax {
			t.Fatalf("attention alias map entry %s is longer than %d: %q", key, attentionAliasMax, alias)
		}
	}
}

func TestActionsNeeded_UsesCustomHint(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "ac-corp", Kind: events.Exited, At: time.Now()})
	lines := m.actionsNeeded()
	if len(lines) != 1 || lines[0].text != "launch AnyConnect" {
		t.Errorf("expected custom hint, got %+v", lines)
	}
}

func TestActionsNeeded_SynthesizesDefaultHint(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "ov-home", Kind: events.Exited, At: time.Now()})
	lines := m.actionsNeeded()
	if len(lines) != 1 {
		t.Fatalf("expected 1 action, got %d", len(lines))
	}
	if !strings.Contains(lines[0].text, "OV-Home") {
		t.Errorf("default hint should mention adapter name; got %q", lines[0].text)
	}
}

func TestView_HidesActionsPanelWhenAllHealthy(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	for _, r := range rowsFixture() {
		m.applyEvent(events.Event{Client: r.Name, Kind: events.Running, At: time.Now()})
	}
	if strings.Contains(m.renderString(), "Actions needed") {
		t.Error("Actions panel should be hidden when every client is healthy")
	}
}

func TestAttentionQueue_ProfileReadyPromptsRoutingPolicy(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.cfg = &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
	}
	m.applyEvent(events.Event{Kind: events.Running, PID: 7, At: time.Now()})
	for _, r := range rowsFixture() {
		m.applyEvent(events.Event{Client: r.Name, Kind: events.Running, At: time.Now()})
	}

	if got := m.actionsNeeded(); len(got) != 0 {
		t.Fatalf("profile-ready next step should not become a warning action, got %+v", got)
	}
	item, ok := m.primaryAttention()
	if !ok || item.level != cfgLevelInfo || item.alias != "profile ready: configure routing policy [r]/[m]" {
		t.Fatalf("profile-ready should produce configure next step, got %+v ok=%t", item, ok)
	}
	out := m.renderInspectorSide(80)
	if !strings.Contains(out, "Next step") || strings.Contains(out, "Actions needed") {
		t.Fatalf("ready profile should render Next step without Actions needed, got:\n%s", out)
	}
}

func TestAttentionQueue_ProfileReadyVerifiesConfiguredPolicy(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.cfg = &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
		Routing: config.Routing{Default: "direct"},
	}
	m.applyEvent(events.Event{Kind: events.Running, PID: 7, At: time.Now()})
	for _, r := range rowsFixture() {
		m.applyEvent(events.Event{Client: r.Name, Kind: events.Running, At: time.Now()})
	}

	item, ok := m.primaryAttention()
	if !ok || item.level != cfgLevelInfo || item.alias != "profile ready: verify route with Trace URL [t]" {
		t.Fatalf("configured policy should produce verify next step, got %+v ok=%t", item, ok)
	}
}

func TestAttentionQueue_ProfileNextStepHiddenByRuntimeWarning(t *testing.T) {
	rows := []ClientRow{{
		Name:  "karing",
		RunBy: "user",
		Type:  "proxy",
		Kind:  "karing",
		Port:  3067,
	}}
	m := newModelWithClients(10, "default", rows, make(chan events.Command, 4))
	m.cfg = &config.Config{SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto}}
	m.applyEvent(events.Event{Kind: events.Running, PID: 7, At: time.Now()})
	m.applyEvent(events.Event{Client: "karing", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "clients.karing.kind",
			Client:     "karing",
			Message:    `karing: proxy client with active TUN adapter "Karing TUN Network Adapter"`,
			Suggestion: "Выключите TUN в Karing: Settings -> TUN -> Off.",
		},
	})

	item, ok := m.primaryAttention()
	if !ok || item.level < cfgLevelWarn || item.target != "karing" {
		t.Fatalf("runtime warning should hide profile next step, got %+v ok=%t", item, ok)
	}
}

func TestView_ShowsActionsPanelWhenAnyDegraded(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.activeTab = tabConflicts
	m.applyEvent(events.Event{Client: "ov-home", Kind: events.Exited, At: time.Now()})
	if !strings.Contains(m.renderString(), "Conflict queue") || !strings.Contains(m.renderString(), "ov-home") {
		t.Error("Conflicts tab should show runtime client actions")
	}
}

func TestRoutingSummary_DegradedWhenClientDown(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.Running, PID: 7, At: time.Now()})
	m.applyEvent(events.Event{Client: "ac-corp", Kind: events.Running, At: time.Now()})
	m.applyEvent(events.Event{Client: "ov-home", Kind: events.Exited, At: time.Now()})
	rt := m.routingRuntimeSummary()
	if rt.level != cfgLevelWarn || !strings.Contains(rt.detail, "sing-box still owns routing") {
		t.Fatalf("routing summary should degrade without losing ownership, got %+v", rt)
	}
}

func TestRoutingSummary_ConfigErrorWhenOwnerCannotStart(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Kind: events.ConfigError, At: time.Now()})
	rt := m.routingRuntimeSummary()
	if rt.level != cfgLevelError || !strings.Contains(rt.detail, "routing owner is not active") {
		t.Fatalf("routing summary should surface owner config errors, got %+v", rt)
	}
}

func TestRoutingTab_ShowsRuntimeLayer(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.activeTab = tabRouting
	// Check settled ownership. Fresh Running events correctly show the
	// three-second stabilization phase in the single routing summary.
	settledAt := time.Now().Add(-time.Minute)
	m.applyEvent(events.Event{Kind: events.Running, PID: 7, At: settledAt})
	for _, r := range rowsFixture() {
		m.applyEvent(events.Event{Client: r.Name, Kind: events.Running, At: settledAt})
	}
	out := m.renderString()
	if !strings.Contains(out, "runtime") || !strings.Contains(out, "ready") {
		t.Fatalf("routing tab should show runtime ownership summary, got:\n%s", out)
	}
}

func TestTraceURLInput_SendsCommand(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModelWithClients(10, "p", rowsFixture(), cmdCh)
	m.activeTab = tabRouting
	m.startupPhase = loaderPhaseRunning

	m = sendKey(m, keyMsgFor("t"))
	if !m.traceFocused {
		t.Fatal("trace input should be focused after [t]")
	}
	m.traceInput.SetValue("https://example.com")
	m = sendKey(m, keyMsgFor("enter"))
	if !m.traceBusy {
		t.Fatal("trace should be marked busy after enter")
	}
	select {
	case cmd := <-cmdCh:
		tr, ok := cmd.(events.CmdTraceURL)
		if !ok {
			t.Fatalf("got %T, want CmdTraceURL", cmd)
		}
		if tr.URL != "https://example.com" {
			t.Fatalf("CmdTraceURL.URL = %q", tr.URL)
		}
	default:
		t.Fatal("no trace command sent")
	}
}

func TestTraceURLPreset_FiresOnDigit(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModelWithClients(10, "p", rowsFixture(), cmdCh)
	m.activeTab = tabRouting
	m.startupPhase = loaderPhaseRunning

	m = sendKey(m, keyMsgFor("t"))
	if !m.traceFocused {
		t.Fatal("trace input should be focused after [t]")
	}
	m = sendKey(m, keyMsgFor("1"))
	if !m.traceBusy {
		t.Fatal("preset should mark trace as busy")
	}
	select {
	case cmd := <-cmdCh:
		tr, ok := cmd.(events.CmdTraceURL)
		if !ok {
			t.Fatalf("got %T, want CmdTraceURL", cmd)
		}
		if tr.URL != "https://www.gstatic.com/generate_204" {
			t.Fatalf("preset URL = %q, want gstatic", tr.URL)
		}
	default:
		t.Fatal("preset did not enqueue trace command")
	}
}

func TestTraceURLPreset_DigitInsideURLDoesNotFire(t *testing.T) {
	cmdCh := make(chan events.Command, 4)
	m := newModelWithClients(10, "p", rowsFixture(), cmdCh)
	m.activeTab = tabRouting
	m.startupPhase = loaderPhaseRunning

	m = sendKey(m, keyMsgFor("t"))
	m.traceInput.SetValue("1.1")
	m = sendKey(m, keyMsgFor("1"))
	select {
	case cmd := <-cmdCh:
		t.Fatalf("preset should not fire when input is non-empty, got %T", cmd)
	default:
	}
}

func TestTracePresetsHint_ListsAllShortcuts(t *testing.T) {
	hint := tracePresetsHint()
	for _, p := range tracePresetList() {
		if !strings.Contains(hint, "["+p.Key+"] "+p.Label) {
			t.Errorf("preset hint missing %s/%s, got %q", p.Key, p.Label, hint)
		}
	}
	if !strings.Contains(hint, "[c] custom") {
		t.Errorf("preset hint missing custom marker: %q", hint)
	}
}

func TestTraceURLResult_RendersChain(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.activeTab = tabRouting
	m.startupPhase = loaderPhaseRunning
	m.applyEvent(events.Event{
		Kind: events.TraceURLChecked,
		At:   time.Now(),
		TraceURL: events.TraceURLResult{
			URL:      "https://example.com",
			Target:   "example.com:443",
			Client:   "v2rayn",
			Outbound: "via:v2rayn",
			Steps: []events.TraceURLStep{
				{Name: "parse", Status: events.TraceStepOK, Detail: "https://example.com"},
				{Name: "policy", Status: events.TraceStepOK, Detail: "routing.default -> v2rayn"},
				{Name: "request", Status: events.TraceStepError, Error: "connection refused"},
			},
		},
	})
	out := m.renderString()
	for _, want := range []string{"Trace URL", "parse", "policy", "request", "connection refused", "v2rayn"} {
		if !strings.Contains(out, want) {
			t.Fatalf("trace render missing %q:\n%s", want, out)
		}
	}
}

func TestClientInspector_ShowsOperationalFields(t *testing.T) {
	rows := []ClientRow{{
		Name:            "ov-corp",
		RunBy:           "master",
		Type:            "tunnel",
		Kind:            "openvpn",
		Path:            "C:/OpenVPN/bin/openvpn.exe",
		Args:            []string{"--config", "corp.ovpn"},
		Adapter:         "OV-Corp",
		Stop:            "kill",
		ShutdownTimeout: 5 * time.Second,
		Profile:         "corp.ovpn",
		AdapterWatcher:  true,
		WaitForUp:       30 * time.Second,
	}}
	m := newModelWithClients(10, "p", rows, make(chan events.Command, 4))
	m.focusIdx = 1
	out := m.renderClientInspector(rows[0], 120)
	for _, want := range []string{"adapter operational-up", "master: C:/OpenVPN/bin/openvpn.exe (+2 args)", "30s", "corp.ovpn", "kill / 5s"} {
		if !strings.Contains(out, want) {
			t.Fatalf("client inspector missing %q:\n%s", want, out)
		}
	}
}

func TestConnectionsTab_ShowsDNSOverridesAndProbeSnapshot(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode: config.SingBoxConfigModeAuto,
			Overrides: config.Overrides{
				ExtraOutbounds: []map[string]any{{"type": "direct", "tag": "extra"}},
				Patches:        []config.JSONPatchOp{{Op: "replace", Path: "/log/level", Value: "debug"}},
			},
		},
		DNS: config.DNS{
			Servers: []config.DNSServer{{Tag: "corp", Address: "10.1.1.1", Detour: "via:ov-corp"}},
			Rules:   []config.DNSRule{{DomainSuffix: []string{".corp.example.com"}, Server: "corp"}},
		},
		Probes: config.Probes{
			Enabled:  true,
			Level:    config.ProbeLevelFull,
			Interval: 30 * time.Second,
			Timeout:  3 * time.Second,
			Access: config.ProbeAccess{
				PublicInternet: true,
			},
		},
	}
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	// height bumped to accommodate the Stack flow + top-strip extensions
	// added by the Transparency plan (Этап 4–5); 120 lines comfortably
	// fits every Diagnose panel including the Probe snapshot recent-check.
	m.width, m.height = 140, 120
	m.cfg = cfg
	m.activeTab = tabConnections
	m.applyEvent(events.Event{
		Kind: events.ProbeChecked,
		At:   time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC),
		ProbeFindings: []events.ConfigFinding{
			{Level: cfgLevelInfo, Field: "probes.e2e.public_tcp", Message: "public TCP reached 1.1.1.1:443"},
		},
	})
	out := m.renderString()
	for _, want := range []string{"Live connections", "Probe snapshot", "public TCP reached"} {
		if !strings.Contains(out, want) {
			t.Fatalf("connections tab missing %q:\n%s", want, out)
		}
	}
	for _, duplicate := range []string{"DNS policy", "Overrides", "Route rules"} {
		if strings.Contains(out, duplicate) {
			t.Fatalf("connections duplicates the policy editor: %s", duplicate)
		}
	}
	m.activeTab, m.flowDepth = tabConflicts, 2
	out = m.renderString()
	for _, want := range []string{"DNS policy", "corp", ".corp.example.com", "Overrides", "extra_outbounds"} {
		if !strings.Contains(out, want) {
			t.Fatalf("policy detail missing %q:\n%s", want, out)
		}
	}
}

// ---- flash edge-trigger ----

func withFlashCounter(t *testing.T) *int {
	t.Helper()
	orig := flashFn
	var count int
	flashFn = func() { count++ }
	t.Cleanup(func() { flashFn = orig })
	return &count
}

// sendEvent threads an event through Update the same way tea.Program does —
// capturing the returned model so value-receiver mutations actually persist
// across calls.
func sendEvent(m model, e events.Event) model {
	next, _ := m.Update(eventMsg(e))
	return next.(model)
}

func TestFlash_FiresOnEmptyToNonEmpty(t *testing.T) {
	count := withFlashCounter(t)
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	// Bring every client to Running first so the Actions panel starts empty.
	for _, r := range rowsFixture() {
		m = sendEvent(m, events.Event{Client: r.Name, Kind: events.Running, At: time.Now()})
	}
	if *count != 0 {
		t.Fatalf("flash should not fire while panel is empty; count=%d", *count)
	}
	// One client goes Down → panel becomes non-empty → flash fires once.
	m = sendEvent(m, events.Event{Client: "ov-home", Kind: events.Exited, At: time.Now()})
	if *count != 1 {
		t.Fatalf("flash should fire exactly once on empty→non-empty; count=%d", *count)
	}
	// Another degradation while still non-empty → no new flash.
	m = sendEvent(m, events.Event{Client: "ac-corp", Kind: events.Exited, At: time.Now()})
	if *count != 1 {
		t.Fatalf("flash should not re-fire while panel stays non-empty; count=%d", *count)
	}
}

func TestFlash_ReFiresAfterPanelClears(t *testing.T) {
	count := withFlashCounter(t)
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	for _, r := range rowsFixture() {
		m = sendEvent(m, events.Event{Client: r.Name, Kind: events.Running, At: time.Now()})
	}
	// Down → flash #1.
	m = sendEvent(m, events.Event{Client: "ov-home", Kind: events.Exited, At: time.Now()})
	// Back to healthy → panel empties.
	m = sendEvent(m, events.Event{Client: "ov-home", Kind: events.Running, At: time.Now()})
	// Down again → flash #2.
	m = sendEvent(m, events.Event{Client: "ac-corp", Kind: events.Exited, At: time.Now()})
	if *count != 2 {
		t.Fatalf("flash should fire again after the panel cleared; count=%d", *count)
	}
}

func TestFlash_FiresOnRuntimeAlert(t *testing.T) {
	count := withFlashCounter(t)
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	for _, r := range rowsFixture() {
		m = sendEvent(m, events.Event{Client: r.Name, Kind: events.Running, At: time.Now()})
	}
	m = sendEvent(m, events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "runtime.singbox.dns",
			Suggestion: "check DNS policy",
		},
	})
	if *count != 1 {
		t.Fatalf("runtime alert should flash on empty-to-non-empty actions, count=%d", *count)
	}
}

func TestFlash_DoesNotFireOnRuntimeAlertClear(t *testing.T) {
	count := withFlashCounter(t)
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	for _, r := range rowsFixture() {
		m = sendEvent(m, events.Event{Client: r.Name, Kind: events.Running, At: time.Now()})
	}
	m = sendEvent(m, events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:      cfgLevelWarn,
			Field:      "runtime.singbox.dns",
			Suggestion: "check DNS policy",
		},
	})
	if *count != 1 {
		t.Fatalf("runtime alert should flash once, count=%d", *count)
	}
	m = sendEvent(m, events.Event{
		Kind: events.RuntimeAlert,
		RuntimeAlert: events.ConfigFinding{
			Level:   cfgLevelInfo,
			Field:   "runtime.singbox.dns",
			Message: "DNS warning cleared",
		},
	})
	if *count != 1 {
		t.Fatalf("runtime alert clear should not flash, count=%d", *count)
	}
	if got := actionNames(m.actionsNeeded()); len(got) != 0 {
		t.Fatalf("runtime alert clear should empty actions, got %v", got)
	}
}

func TestRuntimeAlertsDoNotEvictOlderActiveActionsAfterEight(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	route := events.ConfigFinding{
		Level:   cfgLevelWarn,
		Field:   "routes.default",
		Client:  "karing",
		Message: "Karing owns the default route",
	}
	m.addRuntimeAlert(route)
	for i := 0; i < 12; i++ {
		m.addRuntimeAlert(events.ConfigFinding{
			Level:   cfgLevelWarn,
			Field:   fmt.Sprintf("runtime.test.%02d", i),
			Message: fmt.Sprintf("test runtime warning %d", i),
		})
	}

	foundRoute := false
	for _, alert := range m.runtimeAlerts {
		if runtimeAlertKey(alert) == runtimeAlertKey(route) {
			foundRoute = true
			break
		}
	}
	if !foundRoute {
		t.Fatalf("route ownership alert should stay active after many other alerts: %#v", m.runtimeAlerts)
	}
}

// ---- per-client event attribution ----

func TestApplyEvent_RoutesPerClientKind(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.applyEvent(events.Event{Client: "v2rayn", Kind: events.Running, At: time.Now()})
	if got := m.clientState["v2rayn"].kind; got != events.Running {
		t.Errorf("v2rayn client state = %v, want Running", got)
	}
	// Global (empty Client) event should still drive sing-box fields.
	m.applyEvent(events.Event{Kind: events.Running, PID: 7, At: time.Now()})
	if m.pid != 7 {
		t.Errorf("global event should have set pid=7, got %d", m.pid)
	}
}

// ---- no-clients hint ----

func TestView_ShowsNoClientsHintWhenClientsEmpty(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	m.cfgPath = "C:/test/config.yaml"
	out := m.renderString()
	if !strings.Contains(out, "Клиенты не объявлены") {
		t.Errorf("expected no-clients hint in view, got:\n%s", out)
	}
	if !strings.Contains(out, "C:/test/config.yaml") {
		t.Errorf("expected cfgPath in hint, got:\n%s", out)
	}
	if !strings.Contains(out, "[r]") || !strings.Contains(out, "[w]") {
		t.Errorf("expected routing/config wizard hotkey mention, got:\n%s", out)
	}
}

func TestView_NoClientsHintFallsBackWhenCfgPathEmpty(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.startupPhase = loaderPhaseRunning
	out := m.renderString()
	if !strings.Contains(out, "config.yaml") {
		t.Errorf("expected fallback 'config.yaml' in hint, got:\n%s", out)
	}
}

func TestView_HidesNoClientsHintWhenClientsPresent(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.cfgPath = "C:/test/config.yaml"
	if strings.Contains(m.renderString(), "Клиенты не объявлены") {
		t.Error("no-clients hint should be hidden when clients exist")
	}
}

func TestShouldStartTransparencyScan_GatedByTab(t *testing.T) {
	base := time.Date(2026, 4, 25, 12, 0, 0, 0, time.UTC)

	// Steady state: only Connections (sysproxy panel) and Control
	// (hosts/dns-cache) see the data → only those tabs should pay the
	// syscall cost. Diagnose lost the sysproxy panel when it moved to
	// Connections, so Diagnose returns to the "no scan" steady state.
	cases := []struct {
		tab  dashboardTab
		want bool
	}{
		{tabDashboard, false},
		{tabRouting, false},
		{tabConflicts, false},
		{tabControl, true},
		{tabConnections, true},
		{tabSysProxy, true},
	}
	for _, tc := range cases {
		m := newModel(10, make(chan events.Command, 4))
		m.activeTab = tc.tab
		if got := m.shouldStartTransparencyScan(base); got != tc.want {
			t.Errorf("tab %v cold scan: got %v, want %v", tc.tab, got, tc.want)
		}
		m.transparencyAt = base
		got := m.shouldStartTransparencyScan(base.Add(transparencySnapshotInterval))
		if got != tc.want {
			t.Errorf("tab %v after interval: got %v, want %v", tc.tab, got, tc.want)
		}
	}
}

func TestShouldStartTransparencyScan_BusyBlocksOverlap(t *testing.T) {
	m := newModel(10, make(chan events.Command, 4))
	m.activeTab = tabControl
	m.transparencyBusy = true
	if m.shouldStartTransparencyScan(time.Now()) {
		t.Fatal("busy transparency scan should never start an overlapping scan")
	}
	m.transparencyBusy = false
	m.terminalFocused = false
	if m.shouldStartTransparencyScan(time.Now()) {
		t.Fatal("unfocused transparency must not launch a cold scan")
	}
}

func TestHeader_NamesConfigNextToProfile(t *testing.T) {
	m := newModelWithClients(10, "karing-openvpn-cisco", rowsFixture(), make(chan events.Command, 4))
	m.cfgPath = `C:\vpn-pilot\config.ru-exit.yaml`
	out := m.renderHeader(140)
	if !strings.Contains(out, "Clients") || !strings.Contains(out, "karing-openvpn-cisco") {
		t.Fatalf("header should keep the client profile, got:\n%s", out)
	}
	if !strings.Contains(out, "Routing") || !strings.Contains(out, "ru-exit") {
		t.Fatalf("header should name the routing config next to the client profile, got:\n%s", out)
	}
}

func TestHeader_ConfigAliasHomeForPlainConfig(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.cfgPath = `C:\vpn-pilot\config.yaml`
	if got := m.configAlias(); got != "home" {
		t.Fatalf("config.yaml should read as home, got %q", got)
	}
	if out := m.renderHeader(140); !strings.Contains(out, "home") {
		t.Fatalf("header should name the home config, got:\n%s", out)
	}
}

func TestHeader_OmitsConfigAliasWhenNarrow(t *testing.T) {
	m := newModelWithClients(10, "p", rowsFixture(), make(chan events.Command, 4))
	m.cfgPath = `C:\vpn-pilot\config.ru-exit.yaml`
	if out := m.renderHeader(40); strings.Contains(out, "ru-exit") {
		t.Fatalf("narrow header should drop the config alias, got:\n%s", out)
	}
}
