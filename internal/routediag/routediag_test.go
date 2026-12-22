package routediag

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/winnet"
	"singbox-watchdog/internal/winproc"
)

// liveSnapshotStubs swaps every native data source with a closure for the
// duration of t.
type liveSnapshotStubs struct {
	IfTable          func() ([]winnet.IfRow2, error)
	IPForwardTable   func() ([]winnet.Route, error)
	IPInterfaceTable func() ([]winnet.IPInterface, error)
	AdaptersAddr     func() ([]winnet.AdapterAddress, error)
	NRPTRules        func() ([]winnet.NRPTRule, error)
	Processes        func() ([]winproc.ProcessInfo, error)
	Services         func() ([]winproc.ServiceInfo, error)
}

func installStubs(t *testing.T, s liveSnapshotStubs) {
	t.Helper()
	origIf := ifTableFn
	origRoute := ipForwardTableFn
	origIfaces := ipInterfaceTableFn
	origAdap := adaptersAddrFn
	origNRPT := nrptRulesFn
	origProc := processSnapshotFn
	origSvc := servicesFn
	if s.IfTable != nil {
		ifTableFn = s.IfTable
	}
	if s.IPForwardTable != nil {
		ipForwardTableFn = s.IPForwardTable
	}
	if s.IPInterfaceTable != nil {
		ipInterfaceTableFn = s.IPInterfaceTable
	}
	if s.AdaptersAddr != nil {
		adaptersAddrFn = s.AdaptersAddr
	}
	if s.NRPTRules != nil {
		nrptRulesFn = s.NRPTRules
	}
	if s.Processes != nil {
		processSnapshotFn = s.Processes
	}
	if s.Services != nil {
		servicesFn = s.Services
	}
	t.Cleanup(func() {
		ifTableFn = origIf
		ipForwardTableFn = origRoute
		ipInterfaceTableFn = origIfaces
		adaptersAddrFn = origAdap
		nrptRulesFn = origNRPT
		processSnapshotFn = origProc
		servicesFn = origSvc
	})
}

func TestLiveSnapshot_NativeJoinsAndAnalyzesCompetingDefaultRoute(t *testing.T) {
	installStubs(t, liveSnapshotStubs{
		IfTable: func() ([]winnet.IfRow2, error) {
			return []winnet.IfRow2{
				{IfIndex: 12, Alias: "Cisco AnyConnect", Description: "AnyConnect Virtual Miniport Adapter for Windows", IfType: 53, OperStatusUp: true},
			}, nil
		},
		IPForwardTable: func() ([]winnet.Route, error) {
			return []winnet.Route{
				{DestinationPrefix: "0.0.0.0/0", InterfaceIndex: 12, RouteMetric: 1, NextHop: netip.MustParseAddr("0.0.0.0")},
			}, nil
		},
		IPInterfaceTable: func() ([]winnet.IPInterface, error) {
			return []winnet.IPInterface{
				{InterfaceIndex: 12, AddressFamily: "IPv4", InterfaceMetric: 1, AutomaticMetric: false, Connected: true},
			}, nil
		},
		AdaptersAddr: func() ([]winnet.AdapterAddress, error) {
			return []winnet.AdapterAddress{
				{Name: "Cisco AnyConnect", IfIndex: 12, IfType: 53, OperStatusUp: true,
					DnsServers: []netip.Addr{netip.MustParseAddr("10.1.1.1")}},
			}, nil
		},
		NRPTRules: func() ([]winnet.NRPTRule, error) {
			return []winnet.NRPTRule{
				{DisplayName: "corp", Namespace: []string{"corp.example", "internal.example"}, NameServers: []string{"10.1.1.1", "10.1.1.2"}},
			}, nil
		},
		Processes: func() ([]winproc.ProcessInfo, error) {
			return []winproc.ProcessInfo{
				{PID: 101, Name: "vpnui", Path: `C:\Program Files\Cisco\vpnui.exe`},
				{PID: 200, Name: "explorer", Path: `C:\Windows\explorer.exe`},
			}, nil
		},
		Services: func() ([]winproc.ServiceInfo, error) {
			return []winproc.ServiceInfo{
				{Name: "vpnagent", DisplayName: "Cisco AnyConnect Secure Mobility Agent", Status: "Running", StartType: "Automatic"},
				{Name: "Spooler", DisplayName: "Print Spooler", Status: "Running", StartType: "Automatic"},
			}, nil
		},
	})

	snap, err := LiveSnapshot(context.Background(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.DefaultRoutes) != 1 || snap.DefaultRoutes[0].InterfaceAlias != "Cisco AnyConnect" {
		t.Fatalf("default route alias not joined: %#v", snap.DefaultRoutes)
	}
	if snap.DefaultRoutes[0].InterfaceMetric != 1 {
		t.Fatalf("InterfaceMetric not joined from IPInterfaceTable: %#v", snap.DefaultRoutes)
	}
	if len(snap.DNS) != 1 || snap.DNS[0].ServerAddresses[0] != "10.1.1.1" {
		t.Fatalf("DNS projection wrong: %#v", snap.DNS)
	}
	if len(snap.NRPT) != 1 || len(snap.NRPT[0].Namespace) != 2 {
		t.Fatalf("NRPT projection wrong: %#v", snap.NRPT)
	}
	if len(snap.Processes) != 1 || snap.Processes[0].Name != "vpnui" {
		t.Fatalf("Processes filter wrong: %#v", snap.Processes)
	}
	if len(snap.Services) != 1 || snap.Services[0].Name != "vpnagent" {
		t.Fatalf("Services filter wrong: %#v", snap.Services)
	}

	snap.Adapters = []discover.Adapter{{Name: "Cisco AnyConnect", Up: true, Kind: discover.KindAnyConnect}}
	cfg := &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "VPN Pilot (sing-box-tun)"},
		Clients: map[string]config.ClientSpec{
			"ac": {Type: config.TypeTunnel, Adapter: "Cisco AnyConnect"},
		},
		Profiles:       map[string][]string{"corp": []string{"ac"}},
		DefaultProfile: "corp",
	}
	findings := Analyze(cfg, "corp", snap)
	if len(findings) == 0 {
		t.Fatal("expected findings")
	}
	var sawDefault, sawClient bool
	for _, f := range findings {
		if f.Field == "routes.default" && f.Level == LevelWarn && strings.Contains(f.Message, "Cisco AnyConnect") {
			sawDefault = true
		}
		if f.Client == "ac" && f.Level == LevelWarn {
			sawClient = true
		}
	}
	if !sawDefault {
		t.Fatalf("missing default-route warning: %#v", findings)
	}
	if !sawClient {
		t.Fatalf("missing tunnel client warning: %#v", findings)
	}
}

func TestLiveSnapshot_FiltersToKnownPrefixes(t *testing.T) {
	installStubs(t, liveSnapshotStubs{
		IfTable: func() ([]winnet.IfRow2, error) {
			return []winnet.IfRow2{
				{IfIndex: 60, Alias: "Karing TUN Network Adapter", IfType: 53, OperStatusUp: true},
				{IfIndex: 42, Alias: "singbox-master-tun", IfType: 53, OperStatusUp: true},
			}, nil
		},
		IPForwardTable: func() ([]winnet.Route, error) {
			return []winnet.Route{
				{DestinationPrefix: "0.0.0.0/0", InterfaceIndex: 60, RouteMetric: 0,
					NextHop: netip.MustParseAddr("10.20.0.2")},
				{DestinationPrefix: "0.0.0.0/1", InterfaceIndex: 42, RouteMetric: 1,
					NextHop: netip.MustParseAddr("0.0.0.0")},
				{DestinationPrefix: "128.0.0.0/1", InterfaceIndex: 42, RouteMetric: 1,
					NextHop: netip.MustParseAddr("0.0.0.0")},
				// Misc /24 must be dropped by the prefix filter.
				{DestinationPrefix: "192.168.1.0/24", InterfaceIndex: 60, RouteMetric: 0,
					NextHop: netip.MustParseAddr("0.0.0.0")},
			}, nil
		},
	})

	snap, err := LiveSnapshot(context.Background(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.DefaultRoutes) != 1 || snap.DefaultRoutes[0].DestinationPrefix != "0.0.0.0/0" {
		t.Fatalf("DefaultRoutes filter wrong: %#v", snap.DefaultRoutes)
	}
	if len(snap.OwnerRoutes) != 3 {
		t.Fatalf("OwnerRoutes filter wrong (want 3 = /0 + /1 + /1): %#v", snap.OwnerRoutes)
	}
}

func TestLiveSnapshot_PicksFamilySpecificInterfaceMetric(t *testing.T) {
	installStubs(t, liveSnapshotStubs{
		IfTable: func() ([]winnet.IfRow2, error) {
			return []winnet.IfRow2{
				{IfIndex: 60, Alias: "Karing TUN Network Adapter", OperStatusUp: true},
			}, nil
		},
		IPForwardTable: func() ([]winnet.Route, error) {
			return []winnet.Route{
				{DestinationPrefix: "::/0", InterfaceIndex: 60, RouteMetric: 0,
					NextHop: netip.MustParseAddr("::")},
			}, nil
		},
		IPInterfaceTable: func() ([]winnet.IPInterface, error) {
			return []winnet.IPInterface{
				{InterfaceIndex: 60, AddressFamily: "IPv4", InterfaceMetric: 9, AutomaticMetric: false, Connected: true},
				{InterfaceIndex: 60, AddressFamily: "IPv6", InterfaceMetric: 5, AutomaticMetric: false, Connected: true},
			}, nil
		},
	})

	snap, err := LiveSnapshot(context.Background(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.DefaultRoutes) != 1 {
		t.Fatalf("default route not present: %#v", snap.DefaultRoutes)
	}
	if snap.DefaultRoutes[0].InterfaceMetric != 5 {
		t.Fatalf("expected IPv6 metric 5 (not IPv4 9), got %#v", snap.DefaultRoutes[0])
	}
	if len(snap.IPInterfaces) != 2 {
		t.Fatalf("IPInterfaces alias-join wrong: %#v", snap.IPInterfaces)
	}
	if snap.IPInterfaces[0].AddressFamily != "IPv4" || snap.IPInterfaces[1].AddressFamily != "IPv6" {
		t.Fatalf("AddressFamily preserved wrong: %#v", snap.IPInterfaces)
	}
}

func TestAnalyzeDNSOwnerDisconnectedOpenVPNIsInfo(t *testing.T) {
	snap := Snapshot{
		DefaultRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "VPN Pilot (sing-box-tun)", RouteMetric: 1, InterfaceMetric: 1},
		},
		DNS: []DNSInterface{
			{InterfaceAlias: "OpenVPN TAP-Windows6", ServerAddresses: []string{"10.8.0.1"}},
			{InterfaceAlias: "OpenVPN Data Channel Offload", ServerAddresses: []string{"10.8.0.2"}},
		},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
			{Name: "OpenVPN TAP-Windows6", Up: false, Status: "Disconnected", Kind: discover.KindOpenVPN},
			{Name: "OpenVPN Data Channel Offload", Up: false, Status: "Disconnected", Kind: discover.KindOpenVPN},
		},
	}
	cfg := &config.Config{
		SingBox:        config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "VPN Pilot (sing-box-tun)"},
		DefaultProfile: "default",
	}

	findings := Analyze(cfg, "default", snap)
	var sawInfo int
	for _, f := range findings {
		if f.Field != "dns.owner" || !strings.Contains(f.Message, "OpenVPN") {
			continue
		}
		if f.Level == LevelWarn {
			t.Fatalf("disconnected OpenVPN DNS should not warn: %#v", findings)
		}
		if f.Level == LevelInfo && strings.Contains(f.Message, "disconnected VPN-like interface") {
			sawInfo++
		}
	}
	if sawInfo != 2 {
		t.Fatalf("expected two disconnected OpenVPN DNS info findings, got %d: %#v", sawInfo, findings)
	}
}

func TestAnalyzeDNSOwnerConnectedOpenVPNStillWarns(t *testing.T) {
	snap := Snapshot{
		DefaultRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "VPN Pilot (sing-box-tun)", RouteMetric: 1, InterfaceMetric: 1},
		},
		DNS: []DNSInterface{
			{InterfaceAlias: "OpenVPN TAP-Windows6", ServerAddresses: []string{"10.8.0.1"}},
		},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
			{Name: "OpenVPN TAP-Windows6", Up: true, Status: "Up", Kind: discover.KindOpenVPN},
		},
	}
	cfg := &config.Config{
		SingBox:        config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "VPN Pilot (sing-box-tun)"},
		DefaultProfile: "default",
	}

	findings := Analyze(cfg, "default", snap)
	for _, f := range findings {
		if f.Field == "dns.owner" && strings.Contains(f.Message, "OpenVPN") && f.Level == LevelWarn {
			return
		}
	}
	t.Fatalf("expected connected OpenVPN DNS warning: %#v", findings)
}

func TestAnalyzeDefaultRouteCoveredByPilotSplitIsInfo(t *testing.T) {
	snap := Snapshot{
		DefaultRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Karing TUN Network Adapter", RouteMetric: 0, InterfaceMetric: 0},
		},
		OwnerRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", RouteMetric: 1, InterfaceMetric: 1},
			{DestinationPrefix: "128.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)", RouteMetric: 1, InterfaceMetric: 1},
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Karing TUN Network Adapter", RouteMetric: 0, InterfaceMetric: 0},
		},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
			{Name: "Karing TUN Network Adapter", Up: true, Kind: discover.KindWinTun},
		},
	}
	cfg := &config.Config{
		SingBox:        config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "VPN Pilot (sing-box-tun)"},
		DefaultProfile: "default",
	}

	findings := Analyze(cfg, "default", snap)
	var sawInfo bool
	for _, f := range findings {
		if f.Field != "routes.default" {
			continue
		}
		if f.Level == LevelWarn {
			t.Fatalf("Pilot /1 strict-route should demote competing /0 to info: %#v", findings)
		}
		if f.Level == LevelInfo && strings.Contains(f.Message, "Pilot owns default via split-half /1") && strings.Contains(f.Message, "secondary") {
			sawInfo = true
		}
	}
	if !sawInfo {
		t.Fatalf("expected Pilot /1 route info, got %#v", findings)
	}
}

// B101: with route_exclude_address (B99) sing-box installs a complement-CIDR on
// its TUN instead of the /1 split, so the /0 best-route belongs to the physical
// adapter. Ownership must still read as Info (broad complement blocks cover the
// space) — else the ownership monitor false-fires arbRestart (the B49 loop).
func TestAnalyzeDefaultRouteCoveredByPilotComplementIsInfo(t *testing.T) {
	snap := Snapshot{
		DefaultRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Беспроводная сеть", RouteMetric: 0, InterfaceMetric: 0},
		},
		BroadRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)"},
			{DestinationPrefix: "128.0.0.0/2", InterfaceAlias: "VPN Pilot (sing-box-tun)"},
			{DestinationPrefix: "224.0.0.0/3", InterfaceAlias: "VPN Pilot (sing-box-tun)"},
		},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
		},
	}
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:             config.SingBoxConfigModeAuto,
			TUNInterface:           "VPN Pilot (sing-box-tun)",
			TUNRouteExcludeAddress: []string{"192.168.5.0/24"},
		},
		DefaultProfile: "default",
	}

	findings := Analyze(cfg, "default", snap)
	var sawInfo bool
	for _, f := range findings {
		if f.Field != "routes.default" {
			continue
		}
		if f.Level == LevelWarn {
			t.Fatalf("complement-CIDR ownership must not warn (B101/B49 loop): %#v", findings)
		}
		if f.Level == LevelInfo && strings.Contains(f.Message, "complement") {
			sawInfo = true
		}
	}
	if !sawInfo {
		t.Fatalf("expected complement-ownership info, got %#v", findings)
	}
}

// B101 gate: the complement heuristic only applies when route_exclude_address is
// configured. Without excludes, the same broad blocks (a lone /1 + /2 + /3, no
// matching second /1) do NOT count as ownership — the physical /0 owner warns.
func TestAnalyzeDefaultRouteComplementGatedByExcludes(t *testing.T) {
	snap := Snapshot{
		DefaultRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "Беспроводная сеть", RouteMetric: 0, InterfaceMetric: 0},
		},
		BroadRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/1", InterfaceAlias: "VPN Pilot (sing-box-tun)"},
			{DestinationPrefix: "128.0.0.0/2", InterfaceAlias: "VPN Pilot (sing-box-tun)"},
			{DestinationPrefix: "224.0.0.0/3", InterfaceAlias: "VPN Pilot (sing-box-tun)"},
		},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
		},
	}
	cfg := &config.Config{
		SingBox:        config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "VPN Pilot (sing-box-tun)"},
		DefaultProfile: "default",
	}

	var sawWarn bool
	for _, f := range Analyze(cfg, "default", snap) {
		if f.Field == "routes.default" && f.Level == LevelWarn {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatal("without route_exclude_address the complement heuristic must not suppress the physical-owner warn")
	}
}

// B15: DNS pushed by a declared tunnel client onto its own adapter is
// by-design — Info, not the "turn off TUN/DNS" Warn.
func TestAnalyzeDNSOwnerTunnelClientAdapterIsInfo(t *testing.T) {
	snap := Snapshot{
		DefaultRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "VPN Pilot (sing-box-tun)", RouteMetric: 0, InterfaceMetric: 1},
		},
		DNS: []DNSInterface{
			{InterfaceAlias: "OpenVPN TAP-Windows6", ServerAddresses: []string{"10.8.0.1"}},
		},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
			{Name: "OpenVPN TAP-Windows6", Up: true, Status: "Up", Kind: discover.KindOpenVPN},
		},
	}
	cfg := &config.Config{
		SingBox:        config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "VPN Pilot (sing-box-tun)"},
		DefaultProfile: "default",
		Clients: map[string]config.ClientSpec{
			"openvpn-home": {Type: config.TypeTunnel, Adapter: "OpenVPN TAP-Windows6"},
		},
	}

	findings := Analyze(cfg, "default", snap)
	var sawInfo bool
	for _, f := range findings {
		if f.Field != "dns.owner" {
			continue
		}
		if f.Level == LevelWarn && strings.Contains(f.Message, "OpenVPN") {
			t.Fatalf("tunnel-client DNS must not warn (by-design): %#v", f)
		}
		if f.Level == LevelInfo && strings.Contains(f.Message, "by-design") && f.Client == "openvpn-home" {
			sawInfo = true
		}
	}
	if !sawInfo {
		t.Fatalf("expected by-design Info for tunnel DNS, got %#v", findings)
	}
}

// B15: tunnel client winning the default route by metric while Pilot keeps a
// backup default route is expected — Info, not Warn.
func TestAnalyzeDefaultRouteTunnelOwnerWithPilotBackupIsInfo(t *testing.T) {
	snap := Snapshot{
		DefaultRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "OpenVPN TAP-Windows6", RouteMetric: 0, InterfaceMetric: 1},
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "VPN Pilot (sing-box-tun)", RouteMetric: 5, InterfaceMetric: 5},
		},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
			{Name: "OpenVPN TAP-Windows6", Up: true, Status: "Up", Kind: discover.KindOpenVPN},
		},
	}
	cfg := &config.Config{
		SingBox:        config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "VPN Pilot (sing-box-tun)"},
		DefaultProfile: "default",
		Clients: map[string]config.ClientSpec{
			"openvpn-home": {Type: config.TypeTunnel, Adapter: "OpenVPN TAP-Windows6"},
		},
	}

	findings := Analyze(cfg, "default", snap)
	for _, f := range findings {
		if f.Field == "routes.default" && f.Level == LevelWarn {
			t.Fatalf("tunnel owner with Pilot backup must not warn: %#v", f)
		}
	}
}

// B15: tunnel client holding default while Pilot has NO default route is the
// real problem case — Warn "route MISSING".
func TestAnalyzeDefaultRouteTunnelOwnerWithoutPilotRouteWarns(t *testing.T) {
	snap := Snapshot{
		DefaultRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "OpenVPN TAP-Windows6", RouteMetric: 0, InterfaceMetric: 1},
		},
		Adapters: []discover.Adapter{
			{Name: "OpenVPN TAP-Windows6", Up: true, Status: "Up", Kind: discover.KindOpenVPN},
		},
	}
	cfg := &config.Config{
		SingBox:        config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "VPN Pilot (sing-box-tun)"},
		DefaultProfile: "default",
		Clients: map[string]config.ClientSpec{
			"openvpn-home": {Type: config.TypeTunnel, Adapter: "OpenVPN TAP-Windows6"},
		},
	}

	findings := Analyze(cfg, "default", snap)
	var sawWarn bool
	for _, f := range findings {
		if f.Field == "routes.default" && f.Level == LevelWarn && strings.Contains(f.Message, "MISSING") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected MISSING warn when Pilot has no default route, got %#v", findings)
	}
}

func TestAnalyzeRoleConflictsSingleKaringTUNActiveDoesNotWarn(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {
				Type: config.TypeProxy,
				Kind: config.KindKaring,
				Port: 3067,
			},
		},
		Profiles:       map[string][]string{"default": []string{"karing"}},
		DefaultProfile: "default",
	}
	findings := AnalyzeRoleConflicts(cfg, "default", []discover.Adapter{
		{Name: "Karing TUN Network Adapter", Kind: discover.KindWinTun, Up: true},
	})

	if len(findings) != 0 {
		t.Fatalf("single-client profile should not warn: %#v", findings)
	}
}

func TestAnalyzeRoleConflictsMixedKaringTUNActiveIsInformational(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {
				Type: config.TypeProxy,
				Kind: config.KindKaring,
				Port: 3067,
			},
			"openvpn": {
				Type:    config.TypeTunnel,
				Kind:    config.KindOpenVPN,
				Adapter: "OpenVPN TAP-Windows6",
			},
		},
		Profiles:       map[string][]string{"default": []string{"karing", "openvpn"}},
		DefaultProfile: "default",
	}
	findings := AnalyzeRoleConflicts(cfg, "default", []discover.Adapter{
		{Name: "Karing TUN Network Adapter", Kind: discover.KindWinTun, Up: true},
	})

	if len(findings) != 1 {
		t.Fatalf("findings = %#v", findings)
	}
	f := findings[0]
	if f.Level != LevelInfo || f.Field != "clients.karing.kind" || f.Client != "karing" {
		t.Fatalf("unexpected finding identity: %#v", f)
	}
	if !strings.Contains(f.Message, "Karing TUN Network Adapter") {
		t.Fatalf("message missing adapter name: %#v", f)
	}
	if !strings.Contains(f.Suggestion, "Turn off Karing TUN mode") || !strings.Contains(f.Suggestion, "Keep Karing system proxy ON") {
		t.Fatalf("suggestion missing proxy TUN action: %#v", f)
	}
}

func TestAnalyzeIPv6DefaultRouteStolenWarnsEvenWhenIPv4IsSingBox(t *testing.T) {
	snap := Snapshot{
		DefaultRoutes: []Route{
			{DestinationPrefix: "0.0.0.0/0", InterfaceAlias: "VPN Pilot (sing-box-tun)", RouteMetric: 1, InterfaceMetric: 1},
			{DestinationPrefix: "::/0", InterfaceAlias: "Karing TUN Network Adapter", RouteMetric: 1, InterfaceMetric: 1},
		},
		Adapters: []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Up: true, Kind: discover.KindWinTun},
			{Name: "Karing TUN Network Adapter", Up: true, Kind: discover.KindWinTun},
		},
	}
	cfg := &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "VPN Pilot (sing-box-tun)"},
	}

	findings := Analyze(cfg, "default", snap)
	for _, f := range findings {
		if f.Field == "routes.default" && f.Level == LevelWarn &&
			strings.Contains(f.Message, "IPv6") &&
			strings.Contains(f.Message, "Karing TUN Network Adapter") {
			return
		}
	}
	t.Fatalf("expected IPv6 default-route warning, got %#v", findings)
}

// TestAnalyzeRoleConflictsThroneNekorayAliasMatched pins the canonical-needles
// behaviour: Throne ships under the legacy "Nekoray" adapter name on machines
// that upgraded, and the kind→needles map in clientmeta lists both. Without
// the alias the role-conflict check would silently miss this adapter.
func TestAnalyzeRoleConflictsThroneNekorayAliasMatched(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"throne": {Type: config.TypeProxy, Kind: config.KindThrone, Port: 2080},
			"core":   {Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
		},
		Profiles:       map[string][]string{"default": {"throne", "core"}},
		DefaultProfile: "default",
	}
	findings := AnalyzeRoleConflicts(cfg, "default", []discover.Adapter{
		{Name: "Nekoray Wintun Tunnel", Description: "Wintun Userspace Tunnel", Kind: discover.KindWinTun, Up: true},
	})
	if len(findings) == 0 {
		t.Fatal("expected role-conflict finding for Nekoray-named TUN attributed to Throne")
	}
	hasThrone := false
	for _, f := range findings {
		if f.Client == "throne" {
			hasThrone = true
		}
	}
	if !hasThrone {
		t.Errorf("expected throne client attribution, got: %#v", findings)
	}
}

// TestAnalyzeRoleConflictsForeignTUNNotAttributed asserts the false-positive
// guard: a generic Wintun adapter with no needle-matching name/description
// (e.g. WireGuard's adapter) must NOT get attributed to Karing/v2rayN/etc.
// This is what the old strings.Contains(lower, kind) heuristic could miss in
// the other direction (matching kind="tun" against any TUN-shaped name).
func TestAnalyzeRoleConflictsForeignTUNNotAttributed(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
			"core":   {Type: config.TypeProxy, Kind: config.KindV2rayN, Port: 10808},
		},
		Profiles:       map[string][]string{"default": {"karing", "core"}},
		DefaultProfile: "default",
	}
	findings := AnalyzeRoleConflicts(cfg, "default", []discover.Adapter{
		{Name: "WireGuard Tunnel", Description: "Wintun Userspace Tunnel", Kind: discover.KindWinTun, Up: true},
	})
	if len(findings) != 0 {
		t.Fatalf("WireGuard adapter should not be attributed to Karing/v2rayN: %#v", findings)
	}
}

func TestAnalyzeRoleConflictsDownAdapterIgnored(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {
				Type: config.TypeProxy,
				Kind: config.KindKaring,
				Port: 3067,
			},
		},
		Profiles:       map[string][]string{"default": []string{"karing"}},
		DefaultProfile: "default",
	}
	findings := AnalyzeRoleConflicts(cfg, "default", []discover.Adapter{
		{Name: "Karing TUN Network Adapter", Kind: discover.KindWinTun, Up: false, Status: "Disconnected"},
	})
	if len(findings) != 0 {
		t.Fatalf("down adapter should not warn: %#v", findings)
	}
}
