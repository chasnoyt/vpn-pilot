package leakwatch

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/winnet"
	"singbox-watchdog/internal/winproc"
)

const (
	pidSingBox = uint32(100)
	pidKaring  = uint32(200)
	pidChrome  = uint32(300)
	pidSelf    = uint32(999)
)

func loopback(port int) netip.AddrPort {
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))
}

func listenRow(port int, pid uint32) winnet.TCPRow {
	return winnet.TCPRow{LocalAddr: loopback(port), State: winnet.TCPStateListen, OwningPID: pid}
}

func estabRow(localPort, remotePort int, pid uint32) winnet.TCPRow {
	return winnet.TCPRow{
		LocalAddr:  loopback(localPort),
		RemoteAddr: loopback(remotePort),
		State:      winnet.TCPStateEstab,
		OwningPID:  pid,
	}
}

// testGuard wires a Guard over fixed tables so every test drives the same
// production code path Inspect/sweep take, with only the OS seams replaced.
func testGuard(rows []winnet.TCPRow, alerts *[]events.ConfigFinding) *Guard {
	g := New(nil, nil, func(f events.ConfigFinding) {
		if alerts != nil {
			*alerts = append(*alerts, f)
		}
	})
	g.selfPID = pidSelf
	g.singboxName = "sing-box.exe"
	g.tcpTable = func(winnet.TCPTableClass) ([]winnet.TCPRow, error) { return rows, nil }
	g.procs = func() ([]winproc.ProcessInfo, error) {
		return []winproc.ProcessInfo{
			{PID: pidSingBox, Name: "sing-box.exe"},
			{PID: pidKaring, Name: "karingService.exe"},
			{PID: pidChrome, Name: "chrome.exe"},
		}, nil
	}
	g.sysProxy = func() (discover.WinINETProxy, bool) { return discover.WinINETProxy{}, true }
	return g
}

var (
	testDoors = []Door{{Port: 3066, Client: "karing", Dialled: true}, {Port: 3167, Client: "karing"}}
	testSeats = []Seat{{Port: 3067, Tag: "legacy-proxy-in"}}
)

// healthyRows: sing-box holds the seat and dials the underlay; the underlay
// listens on its own ports. Nothing here is a leak.
func healthyRows() []winnet.TCPRow {
	return []winnet.TCPRow{
		listenRow(3067, pidSingBox),
		listenRow(3066, pidKaring),
		listenRow(3167, pidKaring),
		estabRow(51000, 3066, pidSingBox),
		estabRow(51001, 3066, pidSingBox),
	}
}

func TestDoorsForConfig_ProxyPortsAndSiblingsOnly(t *testing.T) {
	cfg := &config.Config{Clients: map[string]config.ClientSpec{
		"karing":  {Type: config.TypeProxy, Port: 3066, SiblingPorts: []int{3167, 3065, 3066, 0, 70000}},
		"cisco":   {Type: config.TypeTunnel, Adapter: "Ethernet 2"},
		"v2rayn":  {Type: config.TypeProxy, Port: 10809},
		"broken":  {Type: config.TypeProxy, Port: 0},
		"second":  {Type: config.TypeProxy, Port: 3065}, // also declared as karing's sibling
		"padding": {Type: config.TypeTunnel},
	}}
	got := DoorsForConfig(cfg)

	var ports []int
	for _, d := range got {
		ports = append(ports, d.Port)
	}
	want := []int{3065, 3066, 3167, 10809}
	if fmt.Sprint(ports) != fmt.Sprint(want) {
		t.Fatalf("doors = %v, want %v (sorted, deduped, invalid dropped)", ports, want)
	}
	byPort := map[int]Door{}
	for _, d := range got {
		byPort[d.Port] = d
	}
	if !byPort[3066].Dialled {
		t.Error("3066 is the port the pilot dials for karing; Dialled must be true")
	}
	if byPort[3167].Dialled {
		t.Error("3167 is only a sibling port; Dialled must be false")
	}
	if !byPort[3065].Dialled || byPort[3065].Client != "second" {
		t.Errorf("3065 = %+v, want the dialling client to win over the sibling declaration", byPort[3065])
	}
}

func TestSeatsForConfig_ReadsExtraInbounds(t *testing.T) {
	cfg := &config.Config{}
	cfg.SingBox.Overrides.ExtraInbounds = []map[string]any{
		{"type": "http", "listen_port": 18083, "tag": "http-bridge"},
		{"type": "mixed", "listen_port": float64(3067), "tag": "legacy-proxy-in"},
		{"type": "mixed", "tag": "portless"},
	}
	got := SeatsForConfig(cfg)
	if len(got) != 2 {
		t.Fatalf("seats = %+v, want 2 (portless entry dropped)", got)
	}
	if got[0].Port != 3067 || got[0].Tag != "legacy-proxy-in" {
		t.Errorf("first seat = %+v, want 3067/legacy-proxy-in (sorted by port, float port parsed)", got[0])
	}
}

func TestSweep_ProcessSnapshotFailureDoesNotEvictPilot(t *testing.T) {
	var closed []Socket
	var alerts []events.ConfigFinding
	g := evictingGuard(healthyRows(), &alerts, &closed, nil)
	g.notify = nil
	g.procs = func() ([]winproc.ProcessInfo, error) { return nil, fmt.Errorf("snapshot failed") }
	g.sweep(testDoors, testSeats)
	if len(closed) != 0 || len(alerts) != 0 {
		t.Fatalf("unreadable process table caused %d pilot socket closures and %d alerts", len(closed), len(alerts))
	}
}

func TestInspect_HealthyMachineReportsNothing(t *testing.T) {
	g := testGuard(healthyRows(), nil)
	rep := g.Inspect(testDoors, testSeats)

	if !rep.Sampled {
		t.Fatal("Sampled = false on a readable table")
	}
	if len(rep.Intruders) != 0 {
		t.Errorf("intruders = %+v, want none: sing-box dialling its own upstream is the normal path", rep.Intruders)
	}
	if len(rep.Seats) != 1 || !rep.Seats[0].Ours {
		t.Errorf("seats = %+v, want the pilot holding 3067", rep.Seats)
	}
}

func TestInspect_ForeignProcessOnDoorIsAnIntruder(t *testing.T) {
	rows := append(healthyRows(),
		estabRow(52000, 3167, pidChrome),
		estabRow(52001, 3167, pidChrome),
	)
	g := testGuard(rows, nil)
	rep := g.Inspect(testDoors, testSeats)

	if len(rep.Intruders) != 1 {
		t.Fatalf("intruders = %+v, want exactly chrome", rep.Intruders)
	}
	got := rep.Intruders[0]
	if got.Process != "chrome.exe" || got.Conns != 2 || got.Door.Port != 3167 {
		t.Errorf("intruder = %+v, want chrome.exe with 2 connections on port 3167", got)
	}
}

func TestInspect_UnderlayTalkingToItselfIsNotALeak(t *testing.T) {
	// karingService connects to its own listener — a core routing between its
	// own ports, not an application bypassing the pilot.
	rows := append(healthyRows(), estabRow(53000, 3167, pidKaring))
	g := testGuard(rows, nil)

	if rep := g.Inspect(testDoors, testSeats); len(rep.Intruders) != 0 {
		t.Fatalf("intruders = %+v, want none: the port's own holder is not an intruder", rep.Intruders)
	}
}

func TestInspect_WatchdogItselfIsNotALeak(t *testing.T) {
	// The watchdog's own probes and egress bridge legitimately dial the underlay.
	rows := append(healthyRows(), estabRow(54000, 3066, pidSelf))
	g := testGuard(rows, nil)

	if rep := g.Inspect(testDoors, testSeats); len(rep.Intruders) != 0 {
		t.Fatalf("intruders = %+v, want none for the watchdog's own PID", rep.Intruders)
	}
}

func TestInspect_SeatHeldByStranger(t *testing.T) {
	rows := []winnet.TCPRow{
		listenRow(3067, pidKaring), // the underlay moved back onto the pilot's port
		listenRow(3066, pidKaring),
	}
	g := testGuard(rows, nil)
	rep := g.Inspect(testDoors, testSeats)

	if len(rep.Seats) != 1 {
		t.Fatalf("seats = %+v", rep.Seats)
	}
	st := rep.Seats[0]
	if !st.Held || st.Ours || st.Process != "karingService.exe" {
		t.Errorf("seat = %+v, want held by karingService and not ours", st)
	}
}

func TestInspect_SeatFreeIsReportedAsUnheld(t *testing.T) {
	g := testGuard([]winnet.TCPRow{listenRow(3066, pidKaring)}, nil)
	rep := g.Inspect(testDoors, testSeats)

	if len(rep.Seats) != 1 || rep.Seats[0].Held || rep.Seats[0].Ours {
		t.Fatalf("seats = %+v, want one unheld seat", rep.Seats)
	}
}

func TestSweep_EscalatesOnlyAfterTheLeakSurvives(t *testing.T) {
	var alerts []events.ConfigFinding
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	g := testGuard(rows, &alerts)
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	g.sweep(testDoors, testSeats)
	if len(alerts) != 1 || alerts[0].Level != events.SevWarn {
		t.Fatalf("first sweep alerts = %+v, want one SevWarn", alerts)
	}

	for i := 0; i < escalateAfter-1; i++ {
		now = now.Add(watchInterval)
		g.sweep(testDoors, testSeats)
	}
	last := alerts[len(alerts)-1]
	if last.Level != events.SevError {
		t.Fatalf("level after %d sweeps = %v, want SevError", escalateAfter, last.Level)
	}
	if len(alerts) != 2 {
		t.Fatalf("alerts = %d, want 2: the cooldown must suppress the repeat at the same level, "+
			"and only the level change may bypass it", len(alerts))
	}
}

func TestSweep_ClearsWhenTheIntruderGoesAway(t *testing.T) {
	var alerts []events.ConfigFinding
	leaking := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	rows := leaking
	g := testGuard(nil, &alerts)
	g.tcpTable = func(winnet.TCPTableClass) ([]winnet.TCPRow, error) { return rows, nil }
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	g.sweep(testDoors, testSeats)
	if len(alerts) != 1 {
		t.Fatalf("alerts = %+v, want the leak finding", alerts)
	}

	rows = healthyRows()
	now = now.Add(watchInterval)
	g.sweep(testDoors, testSeats)

	if len(alerts) != 2 {
		t.Fatalf("alerts = %d, want a clear after the leak stopped", len(alerts))
	}
	if alerts[1].Level != events.SevInfo || alerts[1].Field != alerts[0].Field {
		t.Errorf("clear = %+v, want SevInfo on the same field %q", alerts[1], alerts[0].Field)
	}
}

func TestSweep_UnreadableTableNeverClears(t *testing.T) {
	// A failed sample says nothing about leaks. Clearing on it would report
	// "resolved" on the strength of missing data.
	var alerts []events.ConfigFinding
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	g := testGuard(rows, &alerts)
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	g.sweep(testDoors, testSeats)
	if len(alerts) != 1 {
		t.Fatalf("alerts = %+v, want the initial finding", alerts)
	}

	g.tcpTable = func(winnet.TCPTableClass) ([]winnet.TCPRow, error) { return nil, fmt.Errorf("access denied") }
	now = now.Add(watchInterval)
	g.sweep(testDoors, testSeats)

	if len(alerts) != 1 {
		t.Fatalf("alerts = %+v, want no new event from an unreadable table", alerts)
	}
	if _, active := g.activeLevel[alerts[0].Field]; !active {
		t.Error("finding was cleared by a failed sample; it must stay outstanding")
	}
}

func TestSweep_SeatFreeThenReclaimedClears(t *testing.T) {
	var alerts []events.ConfigFinding
	rows := []winnet.TCPRow{listenRow(3066, pidKaring)} // seat 3067 unheld
	g := testGuard(nil, &alerts)
	g.tcpTable = func(winnet.TCPTableClass) ([]winnet.TCPRow, error) { return rows, nil }
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	g.sweep(testDoors, testSeats)
	if len(alerts) != 1 || alerts[0].Field != SeatField(3067) || alerts[0].Level != events.SevWarn {
		t.Fatalf("alerts = %+v, want a SevWarn on the free seat", alerts)
	}

	rows = healthyRows()
	now = now.Add(watchInterval)
	g.sweep(testDoors, testSeats)

	if len(alerts) != 2 || alerts[1].Level != events.SevInfo {
		t.Fatalf("alerts = %+v, want a clear once sing-box holds the seat", alerts)
	}
}

func TestSweep_SeatHeldByStrangerIsError(t *testing.T) {
	var alerts []events.ConfigFinding
	g := testGuard([]winnet.TCPRow{listenRow(3067, pidKaring), listenRow(3066, pidKaring)}, &alerts)
	g.nowFn = func() time.Time { return time.Unix(1_700_000_000, 0) }

	g.sweep(testDoors, testSeats)

	if len(alerts) != 1 || alerts[0].Level != events.SevError {
		t.Fatalf("alerts = %+v, want SevError: a stranger answering on the pilot's port reopens the bypass", alerts)
	}
}

func TestSweep_SystemProxyPointingAwayWarns(t *testing.T) {
	var alerts []events.ConfigFinding
	g := testGuard(healthyRows(), &alerts)
	g.nowFn = func() time.Time { return time.Unix(1_700_000_000, 0) }
	g.sysProxy = func() (discover.WinINETProxy, bool) {
		return discover.WinINETProxy{Enable: true, Server: "127.0.0.1:3167"}, true
	}

	g.sweep(testDoors, testSeats)

	if len(alerts) != 1 || alerts[0].Field != SysProxyField || alerts[0].Level != events.SevWarn {
		t.Fatalf("alerts = %+v, want one SevWarn on the system proxy", alerts)
	}
}

func TestSweep_SystemProxyPointingAtPilotIsSilent(t *testing.T) {
	var alerts []events.ConfigFinding
	g := testGuard(healthyRows(), &alerts)
	g.nowFn = func() time.Time { return time.Unix(1_700_000_000, 0) }
	g.sysProxy = func() (discover.WinINETProxy, bool) {
		return discover.WinINETProxy{Enable: true, Server: "127.0.0.1:3067"}, true
	}

	g.sweep(testDoors, testSeats)

	if len(alerts) != 0 {
		t.Fatalf("alerts = %+v, want none: a system proxy aimed at a pilot inbound funnels clients inward", alerts)
	}
}

func TestSweep_DisabledSystemProxyIsSilent(t *testing.T) {
	var alerts []events.ConfigFinding
	g := testGuard(healthyRows(), &alerts)
	g.nowFn = func() time.Time { return time.Unix(1_700_000_000, 0) }
	g.sysProxy = func() (discover.WinINETProxy, bool) {
		return discover.WinINETProxy{Enable: false, Server: "127.0.0.1:3167"}, true
	}

	g.sweep(testDoors, testSeats)

	if len(alerts) != 0 {
		t.Fatalf("alerts = %+v, want none while the proxy is off", alerts)
	}
}

// Regression (2026-09-15): winproc reports "sing-box", the configured path
// yields "sing-box.exe". Comparing them raw made the pilot fail to recognise
// itself — it reported its own inbound as held by a stranger and its own
// upstream dials as a leak.
func TestInspect_PilotRecognisedDespiteExeSuffix(t *testing.T) {
	rows := []winnet.TCPRow{
		listenRow(3067, pidSingBox),
		listenRow(3066, pidKaring),
		estabRow(51000, 3066, pidSingBox),
	}
	g := testGuard(rows, nil)
	g.procs = func() ([]winproc.ProcessInfo, error) {
		return []winproc.ProcessInfo{
			{PID: pidSingBox, Name: "sing-box"}, // no .exe, as the OS reports it
			{PID: pidKaring, Name: "karingService"},
		}, nil
	}
	rep := g.Inspect(testDoors, testSeats)

	if len(rep.Intruders) != 0 {
		t.Errorf("intruders = %+v, want none: sing-box dialling its upstream is not a leak", rep.Intruders)
	}
	if !rep.Seats[0].Ours {
		t.Errorf("seat = %+v, want Ours: the holder IS the pilot", rep.Seats[0])
	}
	if !rep.PilotRunning {
		t.Error("PilotRunning = false while a sing-box process exists")
	}
}

// Regression (2026-09-15): the seat check fired during pre-flight, when
// sing-box has not started yet and every inbound is legitimately unbound.
func TestSweep_FreeSeatIsSilentWhileSingBoxIsNotRunning(t *testing.T) {
	var alerts []events.ConfigFinding
	g := testGuard([]winnet.TCPRow{listenRow(3066, pidKaring)}, &alerts)
	g.procs = func() ([]winproc.ProcessInfo, error) {
		return []winproc.ProcessInfo{{PID: pidKaring, Name: "karingService.exe"}}, nil
	}
	g.nowFn = func() time.Time { return time.Unix(1_700_000_000, 0) }

	g.sweep(testDoors, testSeats)

	if len(alerts) != 0 {
		t.Fatalf("alerts = %+v, want none: an unbound inbound is expected before sing-box starts", alerts)
	}
}

func TestFindings_FreeSeatSkippedWhenPilotNotRunning(t *testing.T) {
	rep := Report{
		Sampled:      true,
		PilotRunning: false,
		Seats:        []SeatState{{Seat: Seat{Port: 3067, Tag: "legacy-proxy-in"}}},
	}
	if got := Findings(rep, "sing-box.exe"); len(got) != 0 {
		t.Fatalf("findings = %+v, want none at pre-flight", got)
	}

	rep.PilotRunning = true
	if got := Findings(rep, "sing-box.exe"); len(got) != 1 {
		t.Fatalf("findings = %+v, want the free-seat finding once sing-box runs", got)
	}
}

func TestSameProcess_IgnoresSuffixAndCase(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"sing-box", "sing-box.exe", true},
		{"SING-BOX.EXE", "sing-box", true},
		{"sing-box", "sing-box", true},
		{"karingService.exe", "sing-box.exe", false},
		{"", "sing-box.exe", false},
	} {
		if got := sameProcess(c.a, c.b); got != c.want {
			t.Errorf("sameProcess(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestSweep_KnownBypassIsLoggedOnceAndNeverAlerted(t *testing.T) {
	var alerts []events.ConfigFinding
	var logs []string
	rows := append(healthyRows(), estabRow(52000, 3066, pidChrome))
	g := New(&config.Config{LeakWatch: config.LeakWatch{KnownBypass: []config.KnownBypass{
		{Process: "chrome.exe", Note: "failover bridge last-resort leg"},
	}}}, func(level, msg string) { logs = append(logs, level+": "+msg) },
		func(f events.ConfigFinding) { alerts = append(alerts, f) })
	g.selfPID = pidSelf
	g.singboxName = "sing-box.exe"
	g.tcpTable = func(winnet.TCPTableClass) ([]winnet.TCPRow, error) { return rows, nil }
	g.procs = func() ([]winproc.ProcessInfo, error) {
		return []winproc.ProcessInfo{
			{PID: pidSingBox, Name: "sing-box.exe"},
			{PID: pidKaring, Name: "karingService.exe"},
			{PID: pidChrome, Name: "chrome.exe"},
		}, nil
	}
	g.sysProxy = func() (discover.WinINETProxy, bool) { return discover.WinINETProxy{}, true }
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	g.sweep(testDoors, testSeats)
	g.sweep(testDoors, testSeats)

	if len(alerts) != 0 {
		t.Fatalf("alerts = %+v, want none for a declared bypass", alerts)
	}
	declared := 0
	for _, l := range logs {
		if strings.Contains(l, "declared bypass") {
			declared++
		}
	}
	if declared != 1 {
		t.Fatalf("declared-bypass log lines = %d, want exactly 1 (on arrival, not every sweep)", declared)
	}
	if !strings.Contains(logs[0], "failover bridge last-resort leg") {
		t.Errorf("log line must carry the configured reason: %q", logs[0])
	}
}

func TestFindings_SkipsKnownBypass(t *testing.T) {
	rep := Report{
		Sampled:   true,
		Intruders: []Intruder{{Door: Door{Port: 3066, Client: "karing"}, PID: 1, Process: "node.exe", Known: true}},
	}
	if got := Findings(rep, "sing-box.exe"); len(got) != 0 {
		t.Fatalf("findings = %+v, want none for a declared bypass", got)
	}
}

func TestNotify_OnlyOnErrorAndRateLimited(t *testing.T) {
	var alerts []events.ConfigFinding
	var toasts []string
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	g := testGuard(rows, &alerts)
	g.notify = func(title, body string) { toasts = append(toasts, title+"|"+body) }
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	// First sweep raises WARN. A single sighting can be a socket already being
	// torn down; interrupting the user over that teaches them to ignore toasts.
	g.sweep(testDoors, testSeats)
	if len(toasts) != 0 {
		t.Fatalf("toasts after WARN = %v, want none", toasts)
	}

	// Surviving escalateAfter sweeps means the application is really using the
	// bypass -- that is worth an interruption.
	for i := 0; i < escalateAfter-1; i++ {
		now = now.Add(watchInterval)
		g.sweep(testDoors, testSeats)
	}
	if len(toasts) != 1 {
		t.Fatalf("toasts after escalation = %v, want exactly 1", toasts)
	}
	if !strings.Contains(toasts[0], "chrome.exe") {
		t.Errorf("toast must name the offending process: %q", toasts[0])
	}

	// Still leaking an hour of sweeps later: the cooldown must hold.
	for i := 0; i < 20; i++ {
		now = now.Add(watchInterval)
		g.sweep(testDoors, testSeats)
	}
	if len(toasts) != 1 {
		t.Fatalf("toasts = %d, want 1: notifyCooldown must suppress repeats", len(toasts))
	}

	// Past the cooldown it may speak again -- the condition is still live and
	// the user may have missed the first one.
	now = now.Add(notifyCooldown + time.Minute)
	g.sweep(testDoors, testSeats)
	if len(toasts) != 2 {
		t.Fatalf("toasts = %d, want 2 after the cooldown elapsed", len(toasts))
	}
}

func TestNotify_KnownBypassNeverNotifies(t *testing.T) {
	var toasts []string
	rows := append(healthyRows(), estabRow(52000, 3066, pidChrome))
	g := New(&config.Config{LeakWatch: config.LeakWatch{KnownBypass: []config.KnownBypass{
		{Process: "chrome.exe", Note: "declared"},
	}}}, nil, nil)
	g.selfPID = pidSelf
	g.singboxName = "sing-box.exe"
	g.tcpTable = func(winnet.TCPTableClass) ([]winnet.TCPRow, error) { return rows, nil }
	g.procs = func() ([]winproc.ProcessInfo, error) {
		return []winproc.ProcessInfo{
			{PID: pidSingBox, Name: "sing-box.exe"},
			{PID: pidKaring, Name: "karingService.exe"},
			{PID: pidChrome, Name: "chrome.exe"},
		}, nil
	}
	g.sysProxy = func() (discover.WinINETProxy, bool) { return discover.WinINETProxy{}, true }
	g.notify = func(title, body string) { toasts = append(toasts, title) }
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	for i := 0; i < escalateAfter+2; i++ {
		g.sweep(testDoors, testSeats)
		now = now.Add(watchInterval)
	}
	if len(toasts) != 0 {
		t.Fatalf("toasts = %v, want none for a declared bypass", toasts)
	}
}

func TestProxyPort_ParsesWinINETForms(t *testing.T) {
	cases := map[string]int{
		"127.0.0.1:3067":                            3067,
		"http=127.0.0.1:3067;https=127.0.0.1:3067":  3067,
		"http://127.0.0.1:18083":                    18083,
		"proxy.corp.local:8080":                     8080,
		"":                                          0,
		"nonsense":                                  0,
	}
	for in, want := range cases {
		if got := proxyPort(in); got != want {
			t.Errorf("proxyPort(%q) = %d, want %d", in, got, want)
		}
	}
}

func TestIntruderField_KeyedByPIDSoRestartsGetAFreshFinding(t *testing.T) {
	a := IntruderField(3167, "chrome.exe", 300)
	b := IntruderField(3167, "chrome.exe", 301)
	if a == b {
		t.Fatal("same field for two PIDs: a restarted application would inherit the old cooldown")
	}
	if IntruderField(3167, "", 300) == "" {
		t.Error("nameless process must still produce a stable field")
	}
}

func TestSingBoxProcessName_DerivedFromConfiguredPath(t *testing.T) {
	cfg := &config.Config{}
	cfg.SingBox.Path = `./sing-box/sing-box.exe`
	if got := singBoxProcessName(cfg); got != "sing-box.exe" {
		t.Errorf("name = %q, want sing-box.exe", got)
	}
	if got := singBoxProcessName(&config.Config{}); got != "sing-box.exe" {
		t.Errorf("empty path name = %q, want the shipped default", got)
	}
}

func TestFindings_RendersReportWithoutLifecycle(t *testing.T) {
	g := testGuard(append(healthyRows(), estabRow(52000, 3167, pidChrome)), nil)
	rep := g.Inspect(testDoors, testSeats)

	got := Findings(rep, "sing-box.exe")
	if len(got) != 1 || got[0].Level != events.SevWarn {
		t.Fatalf("findings = %+v, want one SevWarn for the intruder", got)
	}
	if Findings(Report{}, "sing-box.exe") != nil {
		t.Error("an unsampled report must render no findings")
	}
}

func TestDesktopNotifier_RespectsTheSwitch(t *testing.T) {
	off := false
	cfg := &config.Config{LeakWatch: config.LeakWatch{DesktopNotifications: &off}}
	if got := New(cfg, nil, nil).notify; got == nil {
		t.Fatal("notifier must never be nil")
	}
	// Nop is a distinct function value; compare behaviour instead of identity:
	// a disabled notifier must not touch anything when called.
	New(cfg, nil, nil).notify("title", "body") // must not panic or block

	on := true
	cfg.LeakWatch.DesktopNotifications = &on
	if New(cfg, nil, nil).notify == nil {
		t.Fatal("enabled notifier must be present")
	}
	if !(&config.LeakWatch{}).DesktopNotificationsEnabled() {
		t.Error("unset desktop_notifications must mean enabled")
	}
}

func TestReconfigureAppliesReloadedPolicyAndClearsRetiredFindings(t *testing.T) {
	on, off := true, false
	cfg := &config.Config{
		Clients:   map[string]config.ClientSpec{"underlay": {Type: config.TypeProxy, Port: 3167}},
		SingBox:   config.SingBox{Overrides: config.Overrides{ExtraInbounds: []map[string]any{{"listen_port": 3067, "type": "mixed"}}}},
		LeakWatch: config.LeakWatch{Enforce: &on, DesktopNotifications: &off},
	}
	var alerts []events.ConfigFinding
	rows := []winnet.TCPRow{listenRow(3067, pidKaring), estabRow(52000, 3167, pidChrome)}
	g := testGuard(rows, &alerts)
	g.sysProxy = func() (discover.WinINETProxy, bool) {
		return discover.WinINETProxy{Enable: true, Server: "127.0.0.1:4067"}, true
	}
	before := WatchConfigFor(cfg, "")
	g.Reconfigure(before)
	g.sweep(before.Doors, before.Seats)
	if len(alerts) != 3 {
		t.Fatalf("initial alerts = %+v, want door, inbound and system-proxy warnings", alerts)
	}
	alerts = nil

	reload := cfg.Clone()
	reload.LeakWatch.Enforce = &off
	reload.LeakWatch.KnownBypass = []config.KnownBypass{{Process: "Chrome.EXE", Note: "declared exception"}}
	reload.SingBox.Path = `X:\example\pilot-core.exe`
	reload.SingBox.Overrides.ExtraInbounds[0]["listen_port"] = 4067
	after := WatchConfigFor(reload, "")
	g.Reconfigure(after)
	if len(alerts) != 2 {
		t.Fatalf("reloading before the next sample emitted %+v, want door and inbound clears", alerts)
	}
	for _, f := range alerts {
		if f.Level >= events.SevWarn || (f.Field == IntruderField(3167, "chrome.exe", pidChrome) && f.Client != "underlay") {
			t.Fatalf("wrong clear: %+v", f)
		}
	}
	if g.enforce || g.singboxName != "pilot-core.exe" {
		t.Fatalf("reloaded enforce=%t, seat holder=%q", g.enforce, g.singboxName)
	}
	alerts = nil
	g.sweep(after.Doors, after.Seats)
	if len(alerts) != 1 || alerts[0].Field != SysProxyField || alerts[0].Level >= events.SevWarn {
		t.Fatalf("sweep of reloaded settings = %+v, want old system-proxy finding cleared", alerts)
	}
	if rep := g.Inspect(after.Doors, after.Seats); len(rep.Intruders) != 1 || !rep.Intruders[0].Known {
		t.Fatalf("reload did not apply the bypass allowlist: %+v", rep.Intruders)
	}
}
