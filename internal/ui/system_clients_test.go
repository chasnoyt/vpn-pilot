package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
)

func TestBuildSystemClientRows_MergesPresetWithConfiguredProxy(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"v2": {RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindV2rayN, Color: config.ClientColorBlue, Port: 10808},
		},
		Profiles:       map[string][]string{"p": {"v2"}},
		DefaultProfile: "p",
	}
	rows := buildSystemClientRows(cfg, nil,
		[]discover.Port{{Port: 10808, PID: 42, ProcessName: "v2rayN"}},
		map[string]discover.Binary{discover.BinV2rayN: {Kind: discover.BinV2rayN, Path: `C:\v2rayN\v2rayN.exe`}},
	)

	var row systemClientRow
	for _, r := range rows {
		if r.Kind == config.KindV2rayN {
			row = r
			break
		}
	}
	if row.Kind == "" {
		t.Fatalf("v2rayN row missing: %+v", rows)
	}
	if row.Status != systemClientRunning {
		t.Fatalf("status = %v, want running; row=%+v", row.Status, row)
	}
	if len(row.ConfigNames) != 1 || row.ConfigNames[0] != "v2" {
		t.Fatalf("configured names not merged: %+v", row.ConfigNames)
	}
	if row.Color != config.ClientColorBlue {
		t.Fatalf("color = %q, want %q", row.Color, config.ClientColorBlue)
	}
	if len(rows) != 1 {
		t.Fatalf("expected preset+config to merge into one row, got %+v", rows)
	}
}

func TestBuildSystemClientRows_MergesOpenVPNPresets(t *testing.T) {
	rows := buildSystemClientRows(nil,
		[]discover.Adapter{{
			Name:        "OpenVPN Data Channel Offload",
			Description: "OpenVPN Data Channel Offload",
			Status:      "Up",
			Up:          true,
			Kind:        discover.KindOpenVPN,
		}},
		nil,
		map[string]discover.Binary{discover.BinOpenVPN: {Kind: discover.BinOpenVPN, Path: `C:\Program Files\OpenVPN\bin\openvpn.exe`}},
	)

	var openvpn []systemClientRow
	for _, r := range rows {
		if r.Kind == config.KindOpenVPN {
			openvpn = append(openvpn, r)
		}
	}
	if len(openvpn) != 1 {
		t.Fatalf("OpenVPN presets should merge into one family row, got %+v", openvpn)
	}
	row := openvpn[0]
	if row.Name != "OpenVPN" {
		t.Fatalf("name = %q, want OpenVPN", row.Name)
	}
	if row.RunBy != "user,watchdog" {
		t.Fatalf("run_by = %q, want user,watchdog", row.RunBy)
	}
	if len(row.Signals) != 2 {
		t.Fatalf("signals should be de-duplicated adapter+binary, got %+v", row.Signals)
	}
}

func TestBuildSystemClientRows_TunnelPortDoesNotPromoteToRunningWhenAdapterDown(t *testing.T) {
	// Regression: Cisco Secure Client background services (csc_vpnagent.exe,
	// csc_ui.exe) keep an IPC port up even when no VPN session is connected
	// and Ethernet 2 is Disabled / Disconnected. Pre-fix system_clients
	// promoted the row to "running" via the port loop, producing the
	// contradictory signal "adapter Ethernet 2 down; runtime watcher up".
	// For tunnel kinds the adapter is the source of truth — port alone
	// must stay at "present" (binary installed + helpers alive, no tunnel).
	rows := buildSystemClientRows(nil,
		[]discover.Adapter{{
			Name:        "Ethernet 2",
			Description: "Cisco AnyConnect Virtual Miniport Adapter for Windows x64",
			Status:      "Disabled",
			Up:          false,
			Kind:        discover.KindAnyConnect,
		}},
		[]discover.Port{{Port: 62522, PID: 4242, ProcessName: "csc_vpnagent"}},
		map[string]discover.Binary{discover.BinAnyConnect: {Kind: discover.BinAnyConnect, Path: `C:\Program Files (x86)\Cisco\Cisco Secure Client\vpncli.exe`}},
	)

	var row systemClientRow
	for _, r := range rows {
		if r.Kind == config.KindCisco {
			row = r
			break
		}
	}
	if row.Kind == "" {
		t.Fatalf("Cisco row missing: %+v", rows)
	}
	if row.Status == systemClientRunning {
		t.Fatalf("status = running with adapter Down, want present (false-positive fix)")
	}
	if row.Status != systemClientPresent {
		t.Fatalf("status = %v, want present; row=%+v", row.Status, row)
	}
}

func TestBuildSystemClientRows_TunnelAdapterUpPromotesToRunning(t *testing.T) {
	// Symmetric guarantee: when the adapter IS up, the tunnel really is up
	// and the row should be running (the port-loop gate doesn't accidentally
	// suppress legitimate cases).
	rows := buildSystemClientRows(nil,
		[]discover.Adapter{{
			Name:        "Ethernet 2",
			Description: "Cisco AnyConnect Virtual Miniport Adapter for Windows x64",
			Status:      "Up",
			Up:          true,
			Kind:        discover.KindAnyConnect,
		}},
		[]discover.Port{{Port: 62522, PID: 4242, ProcessName: "csc_vpnagent"}},
		map[string]discover.Binary{discover.BinAnyConnect: {Kind: discover.BinAnyConnect, Path: `C:\Program Files (x86)\Cisco\Cisco Secure Client\vpncli.exe`}},
	)

	var row systemClientRow
	for _, r := range rows {
		if r.Kind == config.KindCisco {
			row = r
			break
		}
	}
	if row.Status != systemClientRunning {
		t.Fatalf("status = %v with adapter Up, want running", row.Status)
	}
}

func TestBuildSystemClientRows_ForeignWireGuardAdapterIsNotAmneziaWG(t *testing.T) {
	// Regression: Yggdrasil (and Mullvad, NetBird, …) ride the WireGuard
	// driver, so their adapters carry the generic "WireGuard Tunnel"
	// description. Pre-fix the AmneziaWG preset matched the bare
	// "wireguard" needle and reported AmneziaWG as "running" off a live
	// Yggdrasil adapter while AmneziaVPN-service was stopped. Installed
	// binary alone must cap the row at "installed".
	rows := buildSystemClientRows(nil,
		[]discover.Adapter{{
			Name:        "Yggdrasil",
			Description: "WireGuard Tunnel",
			Status:      "Up",
			Up:          true,
			Kind:        discover.KindUnknown,
		}},
		nil,
		map[string]discover.Binary{discover.BinAmneziaWG: {Kind: discover.BinAmneziaWG, Path: `C:\Program Files\AmneziaVPN\maintenancetool.exe`}},
	)

	var row systemClientRow
	for _, r := range rows {
		if r.Kind == config.KindAmneziaWG {
			row = r
			break
		}
	}
	if row.Kind == "" {
		t.Fatalf("AmneziaWG row missing: %+v", rows)
	}
	if row.Status != systemClientInstalled {
		t.Fatalf("status = %v, want installed (foreign WG adapter must not promote); row=%+v", row.Status, row)
	}
	for _, s := range row.Signals {
		if strings.Contains(s, "Yggdrasil") {
			t.Fatalf("foreign adapter attributed to AmneziaWG: %+v", row.Signals)
		}
	}
}

func TestBuildSystemClientRows_AmneziaWGDriverAdapterPromotesToRunning(t *testing.T) {
	// Symmetric guarantee: a tunnel brought up by the amneziawg driver
	// carries the "AmneziaWG Tunnel" description and must still promote
	// the preset row to "running" after the needle was narrowed.
	rows := buildSystemClientRows(nil,
		[]discover.Adapter{{
			Name:        "wg-frankfurt-local",
			Description: "AmneziaWG Tunnel",
			Status:      "Up",
			Up:          true,
			Kind:        discover.KindWinTun,
		}},
		nil,
		map[string]discover.Binary{discover.BinAmneziaWG: {Kind: discover.BinAmneziaWG, Path: `C:\Program Files\AmneziaVPN\maintenancetool.exe`}},
	)

	var row systemClientRow
	for _, r := range rows {
		if r.Kind == config.KindAmneziaWG {
			row = r
			break
		}
	}
	if row.Status != systemClientRunning {
		t.Fatalf("status = %v with AmneziaWG adapter Up, want running; row=%+v", row.Status, row)
	}
}

func TestBuildSystemClientRows_DetectsHiddifyAndThrone(t *testing.T) {
	rows := buildSystemClientRows(nil, nil,
		[]discover.Port{
			{Port: 2334, PID: 11, ProcessName: "Hiddify"},
			{Port: 2080, PID: 12, ProcessName: "Throne"},
		},
		map[string]discover.Binary{
			discover.BinHiddify: {Kind: discover.BinHiddify, Path: `C:\Apps\Hiddify\Hiddify.exe`},
			discover.BinThrone:  {Kind: discover.BinThrone, Path: `C:\Apps\Throne\Throne.exe`},
		},
	)

	byKind := map[string]systemClientRow{}
	for _, r := range rows {
		byKind[r.Kind] = r
	}
	for _, kind := range []string{config.KindHiddify, config.KindThrone} {
		row := byKind[kind]
		if row.Kind == "" {
			t.Fatalf("%s row missing: %+v", kind, rows)
		}
		if row.Status != systemClientRunning {
			t.Fatalf("%s status = %v, want running; row=%+v", kind, row.Status, row)
		}
		if len(row.Signals) != 2 {
			t.Fatalf("%s should have binary+port signals, got %+v", kind, row.Signals)
		}
	}
}

func TestBuildSystemClientRows_DetectsHapp(t *testing.T) {
	// Non-default port (10810) + process needle isolates the Happ match from
	// the v2rayN preset, which shares Happ's DefaultPort 10808.
	rows := buildSystemClientRows(nil, nil,
		[]discover.Port{
			{Port: 10810, PID: 21, ProcessName: "Happ"},
		},
		map[string]discover.Binary{
			discover.BinHapp: {Kind: discover.BinHapp, Path: `C:\Program Files\FlyFrogLLC\Happ\Happ.exe`},
		},
	)

	var row systemClientRow
	for _, r := range rows {
		if r.Kind == config.KindHapp {
			row = r
			break
		}
	}
	if row.Kind == "" {
		t.Fatalf("happ row missing: %+v", rows)
	}
	if row.Status != systemClientRunning {
		t.Fatalf("happ status = %v, want running; row=%+v", row.Status, row)
	}
	if len(row.Signals) != 2 {
		t.Fatalf("happ should have binary+port signals, got %+v", row.Signals)
	}
}

func TestRenderSystemClientsBoxMarksActiveWatchdogClient(t *testing.T) {
	m := newModelWithClients(10, "p", []ClientRow{
		{Name: "v2", RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindV2rayN, Port: 10808},
	}, make(chan events.Command, 4))
	m.systemScanBusy = false
	m.systemClientsAt = time.Date(2026, 4, 24, 12, 0, 0, 0, time.UTC)
	m.systemClients = []systemClientRow{{
		Name:        "v2rayN",
		RunBy:       config.RunByUser,
		Type:        config.TypeProxy,
		Kind:        config.KindV2rayN,
		Status:      systemClientRunning,
		Signals:     []string{"port 10808 v2rayN"},
		ConfigNames: []string{"v2"},
	}}

	out := m.renderSystemClientsBox(120)
	for _, want := range []string{"v2rayN", "running", "PILOT", "port 10808"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered panel missing %q:\n%s", want, out)
		}
	}
}

func TestRenderSystemClientsBoxShowsHoursAndMinutes(t *testing.T) {
	m := newModelWithClients(10, "p", nil, make(chan events.Command, 4))
	m.systemClientsAt = time.Date(2026, 4, 24, 12, 34, 56, 0, time.UTC)

	out := m.renderSystemClientsBox(120)
	if !strings.Contains(out, "System VPN clients — 12:34") {
		t.Fatalf("rendered panel missing hour/minute timestamp:\n%s", out)
	}
	if strings.Contains(out, "12:34:56") {
		t.Fatalf("rendered panel still includes seconds:\n%s", out)
	}
}

func TestRenderSystemClientsBoxSplitsRunByAndTypeColumns(t *testing.T) {
	m := newModelWithClients(10, "p", nil, make(chan events.Command, 4))
	m.systemClientsAt = time.Date(2026, 4, 24, 12, 0, 0, 0, time.UTC)
	m.systemClients = []systemClientRow{{
		Name:   "OpenVPN",
		RunBy:  "user,watchdog",
		Type:   config.TypeTunnel,
		Kind:   config.KindOpenVPN,
		Status: systemClientPresent,
	}}

	out := m.renderSystemClientsBox(120)
	for _, want := range []string{"RUN_BY", "TYPE", "user+watchdog", "tunnel"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered panel missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "RUN_BY/TYPE") || strings.Contains(out, "user+watchdog/tunnel") {
		t.Fatalf("rendered panel still combines run_by and type:\n%s", out)
	}
}

// TestSystemClientDisplayStatus_TunnelNotPromotedByZeroValueClientState pins
// the B88 sibling-fix to B86: for tunnel kinds the runtime-state override
// must NOT promote a row to "running" when its ConfigName has no event in
// clientState yet (zero value → events.Starting → stateIsHealthy=true).
// Pre-fix: Cisco AnyConnect with adapter Ethernet 2 Down + ac-corp+anyconnect
// configured but no LinkUp event yet showed status=running even though
// discovery correctly settled on systemClientPresent.
func TestSystemClientDisplayStatus_TunnelNotPromotedByZeroValueClientState(t *testing.T) {
	m := newModelWithClients(10, "p", []ClientRow{
		{Name: "ac-corp", RunBy: config.RunByUser, Type: config.TypeTunnel, Kind: config.KindCisco, Adapter: "Ethernet 2"},
	}, make(chan events.Command, 4))
	m.systemScanBusy = false
	m.systemClientsAt = time.Date(2026, 4, 24, 12, 0, 0, 0, time.UTC)
	// clientState["ac-corp"] is intentionally NOT set — the activator hasn't
	// emitted any event yet (waiting for adapter Up). This reproduces the
	// boot-time false positive.

	row := systemClientRow{
		Name:        "Cisco AnyConnect",
		RunBy:       config.RunByUser,
		Type:        config.TypeTunnel,
		Kind:        config.KindCisco,
		Status:      systemClientPresent, // B86 settled this correctly via the port-loop gate
		Signals:     []string{"adapter Ethernet 2 down", "binary vpncli.exe"},
		ConfigNames: []string{"ac-corp"},
	}
	if got := m.systemClientDisplayStatus(row); got != systemClientPresent {
		t.Fatalf("tunnel row with no clientState event should stay at Present (B88 fix), got %v", got)
	}
}

// TestSystemClientDisplayStatus_ProxyStillPromotedByHealthyClientState pins
// the OTHER side of the gate — proxy kinds keep the runtime-override path
// because port-discovery genuinely can lag behind the activator's first
// LinkUp for SOCKS listeners (Karing 3067). Mirrors the original intent of
// TestRenderSystemClientsBoxUsesRuntimeStateWhenDiscoveryLags.
func TestSystemClientDisplayStatus_ProxyStillPromotedByHealthyClientState(t *testing.T) {
	m := newModelWithClients(10, "p", []ClientRow{
		{Name: "karing", RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
	}, make(chan events.Command, 4))
	m.systemScanBusy = false
	m.systemClientsAt = time.Date(2026, 4, 24, 12, 0, 0, 0, time.UTC)
	m.clientState["karing"] = clientState{kind: events.Running, at: time.Now()}

	row := systemClientRow{
		Name:        "Karing",
		RunBy:       config.RunByUser,
		Type:        config.TypeProxy,
		Kind:        config.KindKaring,
		Status:      systemClientInstalled,
		Signals:     []string{"binary karing.exe", "watch port 3067 closed"},
		ConfigNames: []string{"karing"},
	}
	if got := m.systemClientDisplayStatus(row); got != systemClientRunning {
		t.Fatalf("proxy row with healthy clientState should still promote to Running, got %v", got)
	}
}

func TestRenderSystemClientsBoxUsesRuntimeStateWhenDiscoveryLags(t *testing.T) {
	m := newModelWithClients(10, "p", []ClientRow{
		{Name: "karing", RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
	}, make(chan events.Command, 4))
	m.systemScanBusy = false
	m.systemClientsAt = time.Date(2026, 4, 24, 12, 0, 0, 0, time.UTC)
	m.clientState["karing"] = clientState{kind: events.Running, at: time.Now()}
	m.systemClients = []systemClientRow{{
		Name:        "Karing",
		RunBy:       config.RunByUser,
		Type:        config.TypeProxy,
		Kind:        config.KindKaring,
		Status:      systemClientInstalled,
		Signals:     []string{"binary karing.exe", "watch port 3067 closed"},
		ConfigNames: []string{"karing"},
	}}

	out := m.renderSystemClientsBox(180)
	// Karing's config name obviously matches the display name -> the Pilot line
	// is intentionally suppressed (B); the runtime state + signal still show.
	for _, want := range []string{"Karing", "running", "runtime watcher up", "watch port 3067 closed"} {
		if !strings.Contains(out, want) {
			t.Fatalf("rendered panel missing %q:\n%s", want, out)
		}
	}
}

func TestSystemClientPilotColumn(t *testing.T) {
	m := newModelWithClients(10, "p", []ClientRow{
		{Name: "karing", Type: config.TypeProxy, Kind: config.KindKaring},
		{Name: "ac-corp", Type: config.TypeTunnel, Kind: config.KindCisco},
		{Name: "anyconnect", Type: config.TypeTunnel, Kind: config.KindCisco},
		{Name: "openvpn-corp-x", Type: config.TypeTunnel, Kind: config.KindOpenVPN},
	}, make(chan events.Command, 4))

	cases := []struct {
		name string
		row  systemClientRow
		want string
	}{
		{"unmanaged", systemClientRow{Name: "Hiddify"}, "—"},
		{"obvious-active", systemClientRow{Name: "Karing", ConfigNames: []string{"karing"}}, "karing"},
		{"nonobvious-active", systemClientRow{Name: "OpenVPN", ConfigNames: []string{"openvpn-corp-x"}}, "openvpn-corp-x"},
		{"multi-active", systemClientRow{Name: "Cisco AnyConnect", ConfigNames: []string{"ac-corp", "anyconnect"}}, "ac-corp,anyconnect"},
		{"inactive", systemClientRow{Name: "v2rayN", ConfigNames: []string{"v2-other"}}, "v2-other (off)"},
	}
	for _, tc := range cases {
		if got := m.systemClientPilotColumn(tc.row); got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestSortedSystemClients_PilotThenStatus(t *testing.T) {
	m := newModelWithClients(10, "p", []ClientRow{
		{Name: "karing", Type: config.TypeProxy, Kind: config.KindKaring},
		{Name: "ov", Type: config.TypeTunnel, Kind: config.KindOpenVPN},
	}, make(chan events.Command, 4))
	// Deliberately scrambled input; expect: pilot-managed group first (by status
	// desc within it), then unmanaged group (by status desc, name tie-break).
	m.systemClients = []systemClientRow{
		{Name: "Tailscale", Status: systemClientInstalled},                             // unmanaged installed
		{Name: "Hiddify", Status: systemClientRunning},                                 // unmanaged running
		{Name: "karing", Status: systemClientPresent, ConfigNames: []string{"karing"}}, // managed present
		{Name: "ov", Status: systemClientRunning, ConfigNames: []string{"ov"}},         // managed running
		{Name: "Warp", Status: systemClientRunning},                                    // unmanaged running (after Hiddify)
	}
	var order []string
	for _, r := range m.sortedSystemClients() {
		order = append(order, r.Name)
	}
	// managed{ov(run), karing(present)}, then unmanaged{Hiddify(run), Warp(run), Tailscale(installed)}
	want := []string{"ov", "karing", "Hiddify", "Warp", "Tailscale"}
	if strings.Join(order, ",") != strings.Join(want, ",") {
		t.Errorf("order = %v, want %v", order, want)
	}
}

// Unmanaged rows: hollow ○ dot + muted/dim row, and NO "outside Pilot config"
// sub-line — prominence carries the pilot/unmanaged distinction, not a column
// or an extra line. Managed rows keep the filled ● dot.
func TestSystemClientsPanel_UnmanagedRowMutedNoSubline(t *testing.T) {
	m := newModelWithClients(10, "p", []ClientRow{
		{Name: "karing", Type: config.TypeProxy, Kind: config.KindKaring},
	}, make(chan events.Command, 4))
	m.systemClients = []systemClientRow{
		{Name: "karing", Status: systemClientRunning, ConfigNames: []string{"karing"}, Type: "proxy"},
		{Name: "Hiddify", Status: systemClientRunning, Type: "proxy"}, // unmanaged
	}

	out := m.renderSystemClientsBody(120)
	if strings.Contains(out, "outside Pilot config") {
		t.Errorf("unmanaged sub-line must be gone:\n%s", out)
	}
	if !strings.Contains(out, "○") {
		t.Errorf("unmanaged row should carry the hollow ○ dot:\n%s", out)
	}
	if !strings.Contains(out, "●") {
		t.Errorf("managed row should keep the filled ● dot:\n%s", out)
	}

	// Glyph split per row: managed line has ●, unmanaged line has ○.
	for _, line := range strings.Split(out, "\n") {
		plain := ansi.Strip(line)
		switch {
		case strings.Contains(plain, "karing") && !strings.Contains(plain, "●"):
			t.Errorf("managed karing row lost its ● dot: %q", plain)
		case strings.Contains(plain, "Hiddify") && !strings.Contains(plain, "○"):
			t.Errorf("unmanaged Hiddify row lost its ○ dot: %q", plain)
		}
	}
}
