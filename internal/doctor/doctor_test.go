package doctor

import (
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/routediag"
	"singbox-watchdog/internal/vpnconfig"
)

// stubSystem builds a System with defaults appropriate for a happy-path test.
// Callers override individual fields as needed.
func stubSystem() System {
	return System{
		Adapters: func() []discover.Adapter {
			return []discover.Adapter{
				{Name: "Ethernet", Description: "Intel Ethernet", Kind: discover.KindPhysical, Up: true},
				{Name: "VPN Pilot (sing-box-tun)", Description: "WinTun Userspace Tunnel", Kind: discover.KindWinTun, Up: true},
				{Name: "Cisco AnyConnect", Description: "Cisco AnyConnect Virtual Miniport Adapter", Kind: discover.KindAnyConnect, Up: false},
			}
		},
		ListeningPorts: func() []discover.Port {
			return []discover.Port{{Port: 10808, PID: 1, ProcessName: "v2rayN.exe"}}
		},
		ParseSingBox: func(path string) (discover.SingBoxInfo, error) {
			return discover.SingBoxInfo{
				TUNInterfaceName: "VPN Pilot (sing-box-tun)",
				BindInterfaces:   []string{"Cisco AnyConnect"},
			}, nil
		},
		FileExists:    func(path string) bool { return true },
		RoleConflicts: routediag.AnalyzeRoleConflicts,
	}
}

// happyConfig builds an manual-config config (Mode set explicitly — tests
// don't go through Load/migrate, so we spell the post-migrate shape here).
// For auto-config tests, use happyAutoConfig.
func happyConfig() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			Path:       "C:/singbox/sing-box.exe",
			Config:     "C:/singbox/config.json",
			ConfigMode: config.SingBoxConfigModeManual,
		},
		Clients: map[string]config.ClientSpec{
			"ac-corp": {
				RunBy:     config.RunByUser,
				Type:      config.TypeTunnel,
				Adapter:   "Cisco AnyConnect",
				WaitForUp: 60 * time.Second,
			},
		},
		Profiles:       map[string][]string{"corp": {"ac-corp"}},
		DefaultProfile: "corp",
		Supervisor: config.Supervisor{
			ShutdownTimeout: 15 * time.Second,
			MaxRestarts:     10,
			RestartWindow:   5 * time.Minute,
		},
	}
}

// happyAutoConfig builds a auto-config config with one attach-tunnel
// client, mirroring the post-migrate / post-defaults shape that config.Load
// would produce for a minimal managed setup.
func happyAutoConfig() *config.Config {
	return &config.Config{
		SingBox: config.SingBox{
			Path:          "C:/singbox/sing-box.exe",
			ConfigMode:    config.SingBoxConfigModeAuto,
			EffectivePath: "./sing-box/sing-box.effective.json",
			TUNInterface:  "VPN Pilot (sing-box-tun)",
			Cleanup:       config.CleanupAuto,
		},
		Clients: map[string]config.ClientSpec{
			"ac-corp": {
				RunBy:     config.RunByUser,
				Type:      config.TypeTunnel,
				Kind:      config.KindCisco,
				Adapter:   "Cisco AnyConnect",
				WaitForUp: 60 * time.Second,
			},
		},
		Profiles:       map[string][]string{"corp": {"ac-corp"}},
		DefaultProfile: "corp",
		Supervisor: config.Supervisor{
			ShutdownTimeout: 15 * time.Second,
			MaxRestarts:     10,
			RestartWindow:   5 * time.Minute,
		},
	}
}

func TestRun_HappyPathOnlyInfo(t *testing.T) {
	findings := Run(happyConfig(), stubSystem(), "")
	if HasErrors(findings) {
		t.Fatalf("unexpected errors: %+v", findings)
	}
	// D4 emits an INFO when TUN matches.
	sawInfo := false
	for _, f := range findings {
		if f.Level == LevelInfo {
			sawInfo = true
		}
		if f.Level == LevelWarn {
			t.Fatalf("unexpected warn: %+v", f)
		}
	}
	if !sawInfo {
		t.Fatal("expected at least one INFO finding")
	}
}

func TestRun_Managed_PhysicalNICInTUNInterface_Warn(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.SingBox.TUNInterface = "Ethernet"
	findings := Run(cfg, stubSystem(), "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Field == "singbox.tun_interface" &&
			contains(f.Message, "physical NIC") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected physical-NIC WARN on singbox.tun_interface: %+v", findings)
	}
}

func TestRun_Managed_LocalisedPhysicalNameInTUNInterface_Warn(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.SingBox.TUNInterface = "Подключение по локальной сети"
	findings := Run(cfg, stubSystem(), "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Field == "singbox.tun_interface" {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected physical-NIC WARN for localised name: %+v", findings)
	}
}

func TestRun_External_PhysicalNICInJSONTUN_Warn(t *testing.T) {
	cfg := happyConfig()
	sys := stubSystem()
	sys.ParseSingBox = func(path string) (discover.SingBoxInfo, error) {
		return discover.SingBoxInfo{
			TUNInterfaceName: "Ethernet",
			BindInterfaces:   []string{"Cisco AnyConnect"},
		}, nil
	}
	findings := Run(cfg, sys, "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && contains(f.Field, "inbounds[tun]") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected physical-NIC WARN sourced from external JSON: %+v", findings)
	}
}

func TestRun_SingBoxPathMissing(t *testing.T) {
	cfg := happyConfig()
	cfg.SingBox.Path = ""
	sys := stubSystem()
	findings := Run(cfg, sys, "")
	if !HasErrors(findings) {
		t.Fatalf("expected ERROR: %+v", findings)
	}
}

func TestRun_SingBoxBinaryMissing(t *testing.T) {
	cfg := happyConfig()
	sys := stubSystem()
	sys.FileExists = func(p string) bool { return p != "C:/singbox/sing-box.exe" }
	findings := Run(cfg, sys, "")
	if !HasErrors(findings) {
		t.Fatalf("expected ERROR for missing binary: %+v", findings)
	}
}

func swapBundledCandidates(paths []string) func() {
	return config.SetBundledCandidatesForTest(func() []string { return paths })
}

func TestRun_BundledSingBoxEmitsInfo(t *testing.T) {
	// Simulate a bundled install: autodetected path matches the bundled
	// candidate set, and the file "exists" on disk (FileExists stub default).
	bundled := "C:/watchdog/sing-box/sing-box.exe"
	prev := swapBundledCandidates([]string{bundled})
	defer prev()

	cfg := happyConfig()
	cfg.SingBox.Path = bundled
	findings := Run(cfg, stubSystem(), "")
	if HasErrors(findings) {
		t.Fatalf("unexpected errors for bundled happy-path: %+v", findings)
	}
	sawBundledInfo := false
	for _, f := range findings {
		if f.Level == LevelInfo && f.Field == "singbox.path" {
			sawBundledInfo = true
		}
	}
	if !sawBundledInfo {
		t.Fatalf("expected INFO on bundled path: %+v", findings)
	}
}

func TestRun_BundledMissingSuggestsFetchScript(t *testing.T) {
	bundled := "C:/watchdog/sing-box/sing-box.exe"
	prev := swapBundledCandidates([]string{bundled})
	defer prev()

	cfg := happyConfig()
	cfg.SingBox.Path = bundled
	sys := stubSystem()
	sys.FileExists = func(p string) bool { return p != bundled }
	findings := Run(cfg, sys, "")
	sawFetchHint := false
	for _, f := range findings {
		if f.Level == LevelError && f.Field == "singbox.path" &&
			contains(f.Suggestion, "fetch-singbox.ps1") {
			sawFetchHint = true
		}
	}
	if !sawFetchHint {
		t.Fatalf("expected fetch-singbox.ps1 suggestion for missing bundled binary: %+v", findings)
	}
}

func TestRun_SingBoxConfigUnparseable(t *testing.T) {
	cfg := happyConfig()
	sys := stubSystem()
	sys.ParseSingBox = func(p string) (discover.SingBoxInfo, error) {
		return discover.SingBoxInfo{}, errors.New("boom")
	}
	findings := Run(cfg, sys, "")
	if HasErrors(findings) {
		t.Fatalf("parse error should be WARN, not ERROR: %+v", findings)
	}
	found := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Field == "singbox.config" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected WARN on singbox.config parse: %+v", findings)
	}
}

func TestRun_ClientAdapterNotVisible(t *testing.T) {
	cfg := happyConfig()
	sys := stubSystem()
	// Drop AnyConnect from the visible list.
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "Ethernet", Kind: discover.KindPhysical},
			{Name: "VPN Pilot (sing-box-tun)", Kind: discover.KindWinTun},
		}
	}
	findings := Run(cfg, sys, "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Client == "ac-corp" {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected adapter-not-visible WARN for ac-corp: %+v", findings)
	}
}

func TestRun_ClientAdapterWatcherDownWarns(t *testing.T) {
	cfg := happyConfig()
	spec := cfg.Clients["ac-corp"]
	spec.AdapterWatcher = true
	cfg.Clients["ac-corp"] = spec
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "Cisco AnyConnect", Kind: discover.KindAnyConnect, Up: false},
		}
	}
	findings := Run(cfg, sys, "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Client == "ac-corp" &&
			contains(f.Message, "visible but not operationally up") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected adapter_watcher WARN for down client adapter: %+v", findings)
	}
}

func TestRun_OpenVPNTunnelWithoutAdapterWatcherWarns(t *testing.T) {
	cfg := happyConfig()
	cfg.Clients["openvpn"] = config.ClientSpec{
		RunBy:   config.RunByUser,
		Type:    config.TypeTunnel,
		Kind:    config.KindOpenVPN,
		Adapter: "OpenVPN TAP-Windows6",
	}
	cfg.Profiles["corp"] = []string{"openvpn"}
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{{Name: "OpenVPN TAP-Windows6", Kind: discover.KindTAP, Up: true}}
	}

	findings := Run(cfg, sys, "")

	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Client == "openvpn" &&
			f.Field == "clients.openvpn.adapter_watcher" &&
			contains(f.Message, "false-positive as Up") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected OpenVPN adapter_watcher WARN: %+v", findings)
	}
}

func TestRun_OpenVPNWithAdapterWatcherDoesNotWarnAboutFalseUp(t *testing.T) {
	cfg := happyConfig()
	cfg.Clients["openvpn"] = config.ClientSpec{
		RunBy:          config.RunByUser,
		Type:           config.TypeTunnel,
		Kind:           config.KindOpenVPN,
		Adapter:        "OpenVPN TAP-Windows6",
		AdapterWatcher: true,
	}
	cfg.Profiles["corp"] = []string{"openvpn"}
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{{Name: "OpenVPN TAP-Windows6", Kind: discover.KindTAP, Up: true}}
	}

	findings := Run(cfg, sys, "")

	for _, f := range findings {
		if f.Field == "clients.openvpn.adapter_watcher" {
			t.Fatalf("did not expect OpenVPN adapter_watcher warning: %+v", findings)
		}
	}
}

func TestRun_OpenVPNBootstrapEndpointSuggestsDirectRule(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients = map[string]config.ClientSpec{
		"openvpn": {
			RunBy:          config.RunByUser,
			Type:           config.TypeTunnel,
			Kind:           config.KindOpenVPN,
			Adapter:        "OpenVPN TAP-Windows6",
			AdapterWatcher: true,
		},
	}
	cfg.Profiles = map[string][]string{"corp": {"openvpn"}}
	cfg.DefaultProfile = "corp"
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{{Name: "OpenVPN TAP-Windows6", Kind: discover.KindOpenVPN, Up: false}}
	}
	sys.VPNProfiles = func() []vpnconfig.Profile {
		return []vpnconfig.Profile{{
			Type:    "openvpn",
			Path:    "corp.ovpn",
			Remotes: []vpnconfig.Endpoint{{Host: "203.0.113.35", Port: "18950"}},
		}}
	}
	findings := Run(cfg, sys, "")
	var found Finding
	for _, f := range findings {
		if f.Level == LevelWarn && f.Field == preRoutingOpenVPNBootstrapField {
			found = f
			break
		}
	}
	if found.Field == "" {
		t.Fatalf("expected OpenVPN bootstrap direct recommendation: %+v", findings)
	}
	if !contains(found.Suggestion, `203.0.113.35/32`) || !contains(found.Suggestion, "Routing Setup Master") {
		t.Fatalf("finding should include direct CIDR and master guidance: %+v", found)
	}
}

func TestRun_OpenVPNBootstrapEndpointAutoBootstrapInfo(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Routing.AutoBootstrap = true
	cfg.Clients = map[string]config.ClientSpec{
		"openvpn": {
			RunBy:          config.RunByUser,
			Type:           config.TypeTunnel,
			Kind:           config.KindOpenVPN,
			Adapter:        "OpenVPN TAP-Windows6",
			AdapterWatcher: true,
		},
	}
	cfg.Profiles = map[string][]string{"corp": {"openvpn"}}
	cfg.DefaultProfile = "corp"
	sys := stubSystem()
	sys.VPNProfiles = func() []vpnconfig.Profile {
		return []vpnconfig.Profile{{
			Type:    "openvpn",
			Path:    "corp.ovpn",
			Remotes: []vpnconfig.Endpoint{{Host: "203.0.113.35", Port: "18950"}},
		}}
	}

	findings := Run(cfg, sys, "")
	var found Finding
	for _, f := range findings {
		if f.Field == preRoutingOpenVPNBootstrapField {
			found = f
			break
		}
	}
	if found.Field == "" {
		t.Fatalf("expected OpenVPN bootstrap info: %+v", findings)
	}
	if found.Level != LevelInfo || !contains(found.Suggestion, "routing.auto_bootstrap is enabled") {
		t.Fatalf("auto-bootstrap finding should be INFO: %+v", found)
	}
}

func TestRun_OpenVPNBootstrapEndpointAlreadyDirectDoesNotWarn(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients = map[string]config.ClientSpec{
		"openvpn": {
			RunBy:          config.RunByUser,
			Type:           config.TypeTunnel,
			Kind:           config.KindOpenVPN,
			Adapter:        "OpenVPN TAP-Windows6",
			AdapterWatcher: true,
		},
	}
	cfg.Profiles = map[string][]string{"corp": {"openvpn"}}
	cfg.DefaultProfile = "corp"
	cfg.Routing.Rules = []config.RouteRule{{
		Match:    config.RouteMatch{IPCidr: []string{"203.0.113.35/32"}},
		Outbound: "direct",
	}}
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{{Name: "OpenVPN TAP-Windows6", Kind: discover.KindOpenVPN, Up: true}}
	}
	sys.VPNProfiles = func() []vpnconfig.Profile {
		return []vpnconfig.Profile{{
			Type:    "openvpn",
			Path:    "corp.ovpn",
			Remotes: []vpnconfig.Endpoint{{Host: "203.0.113.35", Port: "18950"}},
		}}
	}
	findings := Run(cfg, sys, "")
	for _, f := range findings {
		if f.Field == preRoutingOpenVPNBootstrapField {
			t.Fatalf("direct-covered OpenVPN endpoint should not warn: %+v", findings)
		}
	}
}

func TestRun_OpenVPNBootstrapEndpointCoveredByExtraRouteRulesDoesNotWarn(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients = map[string]config.ClientSpec{
		"openvpn": {
			RunBy:          config.RunByUser,
			Type:           config.TypeTunnel,
			Kind:           config.KindOpenVPN,
			Adapter:        "OpenVPN TAP-Windows6",
			AdapterWatcher: true,
		},
	}
	cfg.Profiles = map[string][]string{"corp": {"openvpn"}}
	cfg.DefaultProfile = "corp"
	cfg.SingBox.Overrides.ExtraRouteRules = []map[string]any{{
		"ip_cidr":  []any{"203.0.113.35/32"},
		"outbound": "direct",
	}}
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{{Name: "OpenVPN TAP-Windows6", Kind: discover.KindOpenVPN, Up: true}}
	}
	sys.VPNProfiles = func() []vpnconfig.Profile {
		return []vpnconfig.Profile{{
			Type:    "openvpn",
			Path:    "corp.ovpn",
			Remotes: []vpnconfig.Endpoint{{Host: "203.0.113.35", Port: "18950"}},
		}}
	}
	findings := Run(cfg, sys, "")
	for _, f := range findings {
		if f.Field == preRoutingOpenVPNBootstrapField {
			t.Fatalf("extra_route_rules-covered OpenVPN endpoint should not warn: %+v", findings)
		}
	}
}

func TestRun_OpenVPNBootstrapEndpointDefaultDirectDoesNotWarn(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients = map[string]config.ClientSpec{
		"openvpn": {
			RunBy:          config.RunByUser,
			Type:           config.TypeTunnel,
			Kind:           config.KindOpenVPN,
			Adapter:        "OpenVPN TAP-Windows6",
			AdapterWatcher: true,
		},
	}
	cfg.Profiles = map[string][]string{"corp": {"openvpn"}}
	cfg.DefaultProfile = "corp"
	cfg.Routing.Default = "direct"
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{{Name: "OpenVPN TAP-Windows6", Kind: discover.KindOpenVPN, Up: true}}
	}
	sys.VPNProfiles = func() []vpnconfig.Profile {
		return []vpnconfig.Profile{{
			Type:    "openvpn",
			Path:    "corp.ovpn",
			Remotes: []vpnconfig.Endpoint{{Host: "203.0.113.35", Port: "18950"}},
		}}
	}
	findings := Run(cfg, sys, "")
	for _, f := range findings {
		if f.Field == preRoutingOpenVPNBootstrapField {
			t.Fatalf("routing.default direct should cover OpenVPN endpoint: %+v", findings)
		}
	}
}

func TestRun_AnyConnectBootstrapEndpointSuggestsDirectRule(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients = map[string]config.ClientSpec{
		"ac-corp": {
			RunBy:     config.RunByUser,
			Type:      config.TypeTunnel,
			Kind:      config.KindCisco,
			Adapter:   "Cisco AnyConnect",
			WaitForUp: 60 * time.Second,
		},
	}
	cfg.Profiles = map[string][]string{"corp": {"ac-corp"}}
	cfg.DefaultProfile = "corp"
	sys := stubSystem()
	sys.VPNProfiles = func() []vpnconfig.Profile {
		return []vpnconfig.Profile{{
			Type:  "anyconnect",
			Path:  "AC_PROFILE_VPN.xml",
			Hosts: []string{"Corp VPN", "vpn.corp.example"},
		}}
	}
	findings := Run(cfg, sys, "")
	var found Finding
	for _, f := range findings {
		if f.Level == LevelWarn && f.Field == preRoutingAnyConnectBootstrapField {
			found = f
			break
		}
	}
	if found.Field == "" {
		t.Fatalf("expected AnyConnect bootstrap direct recommendation: %+v", findings)
	}
	if found.Client != "ac-corp" || !contains(found.Suggestion, `domain_suffix: ["vpn.corp.example"]`) {
		t.Fatalf("finding should target ac-corp and include direct domain guidance: %+v", found)
	}
}

func TestRun_OpenVPNDCOAdapterMismatchGuidance(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients = map[string]config.ClientSpec{
		"openvpn": {
			RunBy:          config.RunByUser,
			Type:           config.TypeTunnel,
			Kind:           config.KindOpenVPN,
			Adapter:        "OpenVPN TAP-Windows6",
			AdapterWatcher: true,
		},
	}
	cfg.Profiles = map[string][]string{"corp": {"openvpn"}}
	cfg.DefaultProfile = "corp"
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "OpenVPN TAP-Windows6", Kind: discover.KindOpenVPN, Up: false},
			{Name: "OpenVPN Data Channel Offload", Description: "OpenVPN DCO", Kind: discover.KindOpenVPN, Up: true},
		}
	}
	findings := Run(cfg, sys, "")
	for _, f := range findings {
		if f.Level == LevelWarn && f.Client == "openvpn" && contains(f.Message, "DCO adapter") {
			if !contains(f.Suggestion, "disable OpenVPN DCO") {
				t.Fatalf("DCO guidance missing remediation: %+v", f)
			}
			return
		}
	}
	t.Fatalf("expected DCO/TAP mismatch guidance: %+v", findings)
}

func TestRun_ProxyClientPortNotListeningWarns(t *testing.T) {
	cfg := happyConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10809,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "v2rayn"}
	findings := Run(cfg, stubSystem(), "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Client == "v2rayn" &&
			contains(f.Message, "client proxy port 10809 is not listening") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected proxy client port WARN: %+v", findings)
	}
}

// B27 link-attribution: listening alone is not enough — a foreign process
// holding the proxy port must warn; the client's own process must not.
func TestRun_ProxyPortHeldByForeignProcessWarns(t *testing.T) {
	cfg := happyConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "v2rayn"}
	sys := stubSystem()
	sys.ListeningPorts = func() []discover.Port {
		return []discover.Port{{Port: 10808, PID: 4242, ProcessName: "node"}}
	}

	findings := Run(cfg, sys, "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Client == "v2rayn" && contains(f.Message, "held by") {
			if !contains(f.Message, "node") || !contains(f.Suggestion, "v2rayN.exe") {
				t.Fatalf("attribution finding lacks holder/expected detail: %+v", f)
			}
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected port-holder mismatch WARN: %+v", findings)
	}
}

func TestRun_ProxyPortHeldByOwnProcessSilent(t *testing.T) {
	cfg := happyConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "v2rayn"}
	// stubSystem's default listener IS v2rayN.exe on 10808.
	for _, f := range Run(cfg, stubSystem(), "") {
		if f.Client == "v2rayn" && contains(f.Message, "held by") {
			t.Fatalf("own process must not trigger attribution warn: %+v", f)
		}
	}
}

func TestPortHolderMismatchSoftCases(t *testing.T) {
	v2rayn := config.ClientSpec{Type: config.TypeProxy, Kind: config.KindV2rayN, Port: 10808}
	if _, mismatch := portHolderMismatch(v2rayn, discover.Port{Port: 10808, ProcessName: ""}); mismatch {
		t.Fatal("unresolved holder name must stay silent")
	}
	generic := config.ClientSpec{Type: config.TypeProxy, Port: 10808}
	if _, mismatch := portHolderMismatch(generic, discover.Port{Port: 10808, ProcessName: "node"}); mismatch {
		t.Fatal("generic kind has no identity to compare — must stay silent")
	}
	if _, mismatch := portHolderMismatch(v2rayn, discover.Port{Port: 10808, ProcessName: "v2rayN-With-Core"}); mismatch {
		t.Fatal("alternate canonical executable must match")
	}
}

func TestRun_BindInterfaceCoverageGap(t *testing.T) {
	cfg := happyConfig()
	sys := stubSystem()
	sys.ParseSingBox = func(p string) (discover.SingBoxInfo, error) {
		return discover.SingBoxInfo{
			TUNInterfaceName: "VPN Pilot (sing-box-tun)",
			BindInterfaces:   []string{"Ethernet"}, // missing AnyConnect
		}, nil
	}
	findings := Run(cfg, sys, "")
	sawBindWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Field == "singbox.config.outbounds" && f.Client == "ac-corp" {
			sawBindWarn = true
		}
	}
	if !sawBindWarn {
		t.Fatalf("expected bind_interface coverage WARN: %+v", findings)
	}
}

func TestRun_LaunchBinaryMissing(t *testing.T) {
	cfg := happyConfig()
	cfg.Clients["karing"] = config.ClientSpec{
		RunBy: config.RunByMaster,
		Type:  config.TypeProxy,
		Port:  7890,
		Path:  "C:/karing/karing.exe",
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "karing"}
	sys := stubSystem()
	sys.FileExists = func(p string) bool { return p != "C:/karing/karing.exe" }
	findings := Run(cfg, sys, "")
	if !HasErrors(findings) {
		t.Fatalf("expected ERROR for missing launch path: %+v", findings)
	}
}

func TestRun_ProxyPortOutOfRange(t *testing.T) {
	cfg := happyConfig()
	cfg.Clients["bad"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Port:  70000,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "bad"}
	findings := Run(cfg, stubSystem(), "")
	if !HasErrors(findings) {
		t.Fatalf("expected ERROR for port out of range: %+v", findings)
	}
}

func TestRun_WaitForUpExceedsRestartWindow(t *testing.T) {
	cfg := happyConfig()
	spec := cfg.Clients["ac-corp"]
	spec.WaitForUp = 10 * time.Minute // > 5m restart_window
	cfg.Clients["ac-corp"] = spec
	findings := Run(cfg, stubSystem(), "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Client == "ac-corp" &&
			contains(f.Field, "wait_for_up") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected wait_for_up WARN: %+v", findings)
	}
}

// TestRun_Managed_GeneratorDryRun_InvalidOverride verifies J7.2: in managed
// mode a bad override (invalid JSON Patch path) surfaces as an ERROR via
// checkGeneratorDryRun.
func TestRun_Managed_GeneratorDryRun_InvalidOverride(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.SingBox.Overrides.Patches = []config.JSONPatchOp{
		{Op: "remove", Path: "/dns/rules/0"},
	}
	findings := Run(cfg, stubSystem(), "")
	sawErr := false
	for _, f := range findings {
		if f.Level == LevelError && f.Field == "singbox (auto)" {
			sawErr = true
		}
	}
	if !sawErr {
		t.Fatalf("expected generator-dry-run ERROR for invalid patch path: %+v", findings)
	}
}

// TestRun_Managed_GeneratorDryRun_DuplicateTag verifies J6.4 + J7.2: an
// extra_outbound tag colliding with a generated client tag trips the
// generator dry-run and surfaces as an ERROR Finding.
func TestRun_Managed_GeneratorDryRun_DuplicateTag(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.SingBox.Overrides.ExtraOutbounds = []map[string]any{
		{"type": "direct", "tag": "ac-corp"}, // collides with the client tag
	}
	findings := Run(cfg, stubSystem(), "")
	sawErr := false
	for _, f := range findings {
		if f.Level == LevelError && f.Field == "singbox (auto)" &&
			contains(f.Message, "duplicate tag") {
			sawErr = true
		}
	}
	if !sawErr {
		t.Fatalf("expected generator-dry-run ERROR for duplicate tag: %+v", findings)
	}
}

// TestRun_Managed_HappyPath_NoErrors: a valid managed config doesn't emit
// spurious errors / warnings from the mode-aware checks. No sing-box JSON
// is read (generator is the source of truth).
func TestRun_Managed_HappyPath_NoErrors(t *testing.T) {
	stubPnputilLookPath(t, "C:/Windows/System32/pnputil.exe", nil)
	cfg := happyAutoConfig()
	findings := Run(cfg, stubSystem(), "")
	if HasErrors(findings) {
		t.Fatalf("unexpected errors on managed happy path: %+v", findings)
	}
	for _, f := range findings {
		if f.Level == LevelWarn {
			t.Fatalf("unexpected WARN on managed happy path: %+v", f)
		}
	}
}

func TestCheckPnputilAvailable_CleanupOffSkipsCheck(t *testing.T) {
	stubPnputilLookPath(t, "", exec.ErrNotFound)
	cfg := happyAutoConfig()
	cfg.SingBox.Cleanup = config.CleanupOff

	findings := checkPnputilAvailable(cfg)

	if len(findings) != 0 {
		t.Fatalf("cleanup=off should skip pnputil check, got %+v", findings)
	}
}

func TestCheckPnputilAvailable_CleanupAutoFoundNoFinding(t *testing.T) {
	stubPnputilLookPath(t, "C:/Windows/System32/pnputil.exe", nil)
	cfg := happyAutoConfig()

	findings := checkPnputilAvailable(cfg)

	if len(findings) != 0 {
		t.Fatalf("found pnputil should not emit finding, got %+v", findings)
	}
}

func TestCheckPnputilAvailable_CleanupAutoMissingWarns(t *testing.T) {
	stubPnputilLookPath(t, "", exec.ErrNotFound)
	cfg := happyAutoConfig()

	findings := checkPnputilAvailable(cfg)

	if len(findings) != 1 {
		t.Fatalf("missing pnputil should emit one finding, got %+v", findings)
	}
	got := findings[0]
	if got.Level != LevelWarn || got.Field != "singbox.cleanup" || !contains(got.Message, "pnputil") {
		t.Fatalf("unexpected pnputil finding: %+v", got)
	}
}

func TestRun_Managed_BootstrapNoProfile_NoErrors(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			Path:          "C:/singbox/sing-box.exe",
			ConfigMode:    config.SingBoxConfigModeAuto,
			EffectivePath: "./sing-box/sing-box.effective.json",
			TUNInterface:  config.DefaultTUNInterface,
			Cleanup:       config.CleanupAuto,
		},
		Routing: config.Routing{Default: "direct"},
		Supervisor: config.Supervisor{
			ShutdownTimeout: 15 * time.Second,
			MaxRestarts:     10,
			RestartWindow:   5 * time.Minute,
		},
	}
	findings := Run(cfg, stubSystem(), "")
	if HasErrors(findings) {
		t.Fatalf("unexpected errors on managed bootstrap: %+v", findings)
	}
}

// TestRun_RoleConflict_V2rayNTUNActive_Info verifies that mere proxy-client
// TUN presence is informational; route/DNS ownership checks carry WARNs.
func TestRun_RoleConflict_V2rayNTUNActive_Info(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "v2rayn"}

	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "Ethernet", Kind: discover.KindPhysical, Up: true},
			{Name: "Cisco AnyConnect", Kind: discover.KindAnyConnect, Up: true},
			{Name: "v2rayN-TUN", Kind: discover.KindWinTun, Up: true},
		}
	}

	findings := Run(cfg, sys, "")
	sawInfo := false
	for _, f := range findings {
		if f.Level == LevelInfo && f.Client == "v2rayn" &&
			contains(f.Field, "clients.v2rayn.kind") &&
			contains(f.Message, "active TUN adapter") {
			sawInfo = true
		}
	}
	if !sawInfo {
		t.Fatalf("expected role-conflict INFO for v2rayn: %+v", findings)
	}
}

func TestRun_RoleConflict_UsesSystemAnalyzer(t *testing.T) {
	cfg := happyAutoConfig()
	sys := stubSystem()
	called := false
	sys.RoleConflicts = func(gotCfg *config.Config, profile string, adapters []discover.Adapter) []routediag.Finding {
		called = true
		if gotCfg != cfg {
			t.Fatal("role-conflict analyzer received different config")
		}
		if profile != "corp" {
			t.Fatalf("profile = %q, want corp", profile)
		}
		if len(adapters) == 0 {
			t.Fatal("expected adapters from System to be passed to analyzer")
		}
		return []routediag.Finding{{
			Level:      routediag.LevelWarn,
			Field:      "clients.mock.kind",
			Client:     "mock",
			Message:    "mock role conflict",
			Suggestion: "mock suggestion",
		}}
	}

	findings := Run(cfg, sys, "corp")
	if !called {
		t.Fatal("role-conflict analyzer was not called")
	}
	for _, f := range findings {
		if f.Field == "clients.mock.kind" && f.Client == "mock" && f.Level == LevelWarn {
			return
		}
	}
	t.Fatalf("mock role-conflict finding was not surfaced: %+v", findings)
}

// TestRun_RoleConflict_KaringTUNActive_Info: karing + karing-tun up → INFO.
func TestRun_RoleConflict_KaringTUNActive_Info(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients["karing"] = config.ClientSpec{
		RunBy: config.RunByMaster,
		Type:  config.TypeProxy,
		Kind:  config.KindKaring,
		Port:  7890,
		Path:  "C:/karing/karing.exe",
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "karing"}

	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "Cisco AnyConnect", Kind: discover.KindAnyConnect, Up: true},
			{Name: "karing-tun", Kind: discover.KindWinTun, Up: true},
		}
	}

	findings := Run(cfg, sys, "")
	sawInfo := false
	for _, f := range findings {
		if f.Level == LevelInfo && f.Client == "karing" &&
			contains(f.Message, "karing-tun") &&
			contains(f.Suggestion, "Turn off Karing TUN mode") &&
			contains(f.Suggestion, "Keep Karing system proxy ON") {
			sawInfo = true
		}
	}
	if !sawInfo {
		t.Fatalf("expected role-conflict INFO for karing: %+v", findings)
	}
}

func TestRun_RoleConflict_SingleKaringTUNActive_NoWarn(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients = map[string]config.ClientSpec{
		"karing": {
			RunBy: config.RunByMaster,
			Type:  config.TypeProxy,
			Kind:  config.KindKaring,
			Port:  3067,
			Path:  "C:/karing/karing.exe",
		},
	}
	cfg.Profiles = map[string][]string{"karing-only": {"karing"}}
	cfg.DefaultProfile = "karing-only"

	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "VPN Pilot (sing-box-tun)", Kind: discover.KindWinTun, Up: true},
			{Name: "Karing TUN Network Adapter", Kind: discover.KindWinTun, Up: true},
		}
	}

	findings := Run(cfg, sys, "")
	for _, f := range findings {
		if f.Level == LevelWarn && f.Client == "karing" &&
			contains(f.Field, "clients.karing.kind") {
			t.Fatalf("single-client Karing profile should not get role-conflict WARN: %+v", f)
		}
	}
}

func TestRun_RoleConflict_HiddifyAndThroneTUNActive_Info(t *testing.T) {
	cases := []struct {
		name    string
		kind    string
		port    int
		adapter string
	}{
		{name: "hiddify", kind: config.KindHiddify, port: 2334, adapter: "Hiddify-TUN"},
		{name: "throne", kind: config.KindThrone, port: 2080, adapter: "Throne-TUN"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := happyAutoConfig()
			cfg.Clients[tc.name] = config.ClientSpec{
				RunBy: config.RunByUser,
				Type:  config.TypeProxy,
				Kind:  tc.kind,
				Port:  tc.port,
			}
			cfg.Profiles["corp"] = []string{"ac-corp", tc.name}

			sys := stubSystem()
			sys.Adapters = func() []discover.Adapter {
				return []discover.Adapter{
					{Name: "Cisco AnyConnect", Kind: discover.KindAnyConnect, Up: true},
					{Name: tc.adapter, Kind: discover.KindWinTun, Up: true},
				}
			}

			findings := Run(cfg, sys, "")
			sawInfo := false
			for _, f := range findings {
				if f.Level == LevelInfo && f.Client == tc.name &&
					contains(f.Message, tc.adapter) {
					sawInfo = true
				}
			}
			if !sawInfo {
				t.Fatalf("expected role-conflict INFO for %s: %+v", tc.name, findings)
			}
		})
	}
}

// TestRun_RoleConflict_NoClientTUN_NoFinding: proxy-client kind present
// but no matching adapter up → no role-conflict finding.
func TestRun_RoleConflict_NoClientTUN_NoFinding(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "v2rayn"}

	// stubSystem has no adapter containing "v2rayn".
	findings := Run(cfg, stubSystem(), "")
	for _, f := range findings {
		if f.Client == "v2rayn" && contains(f.Field, "clients.v2rayn.kind") {
			t.Fatalf("unexpected role-conflict finding when v2rayn TUN is absent: %+v", f)
		}
	}
}

// TestRun_RoleConflict_DownAdapterIgnored: a matching adapter that is not
// operationally up must not trigger the finding — the conflict requires
// two *active* routing owners.
func TestRun_RoleConflict_DownAdapterIgnored(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "v2rayn"}

	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "v2rayN-TUN", Kind: discover.KindWinTun, Up: false}, // down
		}
	}

	findings := Run(cfg, sys, "")
	for _, f := range findings {
		if f.Client == "v2rayn" && contains(f.Field, "clients.v2rayn.kind") {
			t.Fatalf("unexpected role-conflict finding for down adapter: %+v", f)
		}
	}
}

// TestRun_RoleConflict_TunnelKindSkipped: cisco/openvpn/amneziawg kinds are
// out of scope for MVP (tunnel-client full-tunnel detection is future work).
func TestRun_RoleConflict_TunnelKindSkipped(t *testing.T) {
	cfg := happyAutoConfig()
	// ac-corp already has kind=cisco; add a matching-looking adapter and
	// ensure no role-conflict finding fires.
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "Cisco AnyConnect", Kind: discover.KindAnyConnect, Up: true},
			{Name: "cisco-tun", Kind: discover.KindWinTun, Up: true}, // would match if cisco were in scope
		}
	}
	findings := Run(cfg, sys, "")
	for _, f := range findings {
		if f.Client == "ac-corp" && contains(f.Field, "clients.ac-corp.kind") {
			t.Fatalf("tunnel-kind role-conflict finding unexpectedly emitted: %+v", f)
		}
	}
}

func TestRun_RoutingPolicy_BroadCIDRBeforeNarrowDifferentOutbound_Warn(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "v2rayn"}
	cfg.Routing.Rules = []config.RouteRule{
		{
			Match:    config.RouteMatch{IPCidr: []string{"10.0.0.0/8"}},
			Outbound: "via:ac-corp",
		},
		{
			Match:    config.RouteMatch{IPCidr: []string{"10.20.0.0/16"}},
			Outbound: "via:v2rayn",
		},
	}

	findings := Run(cfg, stubSystem(), "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Field == "routing.rules[1].match" &&
			contains(f.Message, "broader") && contains(f.Message, "shadowed") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected broad CIDR shadowing WARN: %+v", findings)
	}
}

func TestRun_RoutingPolicy_NarrowDomainBeforeBroadDifferentOutbound_Info(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "v2rayn"}
	cfg.Routing.Rules = []config.RouteRule{
		{
			Match:    config.RouteMatch{DomainSuffix: []string{".corp.example.com"}},
			Outbound: "via:ac-corp",
		},
		{
			Match:    config.RouteMatch{DomainSuffix: []string{".example.com"}},
			Outbound: "via:v2rayn",
		},
	}

	findings := Run(cfg, stubSystem(), "")
	sawInfo := false
	for _, f := range findings {
		if f.Level == LevelWarn && contains(f.Field, "routing.rules") {
			t.Fatalf("narrower-before-broader should not warn: %+v", f)
		}
		if f.Level == LevelInfo && f.Field == "routing.rules[0].match" &&
			contains(f.Message, "narrower exception") {
			sawInfo = true
		}
	}
	if !sawInfo {
		t.Fatalf("expected specialization INFO: %+v", findings)
	}
}

func TestRun_RoutingPolicy_SameProcessDifferentOutbound_Warn(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "v2rayn"}
	cfg.Routing.Rules = []config.RouteRule{
		{
			Match:    config.RouteMatch{ProcessName: []string{"teams.exe"}},
			Outbound: "via:ac-corp",
		},
		{
			Match:    config.RouteMatch{ProcessName: []string{"TEAMS.EXE"}},
			Outbound: "via:v2rayn",
		},
	}

	findings := Run(cfg, stubSystem(), "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Field == "routing.rules[1].match" &&
			contains(f.Message, "same match zone") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected same-process overlap WARN: %+v", findings)
	}
}

func TestRun_RoutingPolicy_DNSViaMismatch_Warn(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients["v2rayn"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  config.KindV2rayN,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "v2rayn"}
	cfg.Routing.Rules = []config.RouteRule{
		{
			Match:    config.RouteMatch{DomainSuffix: []string{".corp.example.com"}},
			Outbound: "via:ac-corp",
		},
	}
	cfg.DNS.Servers = []config.DNSServer{
		{Tag: "corp", Address: "10.1.1.1", Detour: "via:v2rayn"},
	}
	cfg.DNS.Rules = []config.DNSRule{
		{DomainSuffix: []string{".corp.example.com"}, Server: "corp"},
	}

	findings := Run(cfg, stubSystem(), "")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Field == "dns.rules[0].server" &&
			contains(f.Message, "uses via via:v2rayn") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected DNS via mismatch WARN: %+v", findings)
	}
}

func TestRun_RoutingPolicy_OutboundOutsideActiveProfile_Warn(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Clients["backup"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp"}
	cfg.Profiles["backup"] = []string{"backup"}
	cfg.Routing.Default = "via:backup"

	findings := Run(cfg, stubSystem(), "corp")
	sawWarn := false
	for _, f := range findings {
		if f.Level == LevelWarn && f.Field == "routing.default" &&
			f.Client == "backup" && contains(f.Message, "not in active profile") {
			sawWarn = true
		}
	}
	if !sawWarn {
		t.Fatalf("expected active-profile outbound WARN: %+v", findings)
	}
}

func TestRun_NoProfileOK(t *testing.T) {
	// Legacy single-process config (no clients, no profiles). Doctor should
	// still run sing-box checks but skip per-client scans.
	cfg := &config.Config{
		SingBox: config.SingBox{
			Path:        "sing-box.exe",
			Config:      "config.json",
			TUNAdapters: []string{"VPN Pilot (sing-box-tun)"},
		},
	}
	findings := Run(cfg, stubSystem(), "")
	if HasErrors(findings) {
		t.Fatalf("unexpected ERROR on legacy config: %+v", findings)
	}
}

func TestHasErrorsHasWarnings(t *testing.T) {
	fs := []Finding{
		{Level: LevelInfo},
		{Level: LevelWarn},
	}
	if HasErrors(fs) {
		t.Fatal("no errors expected")
	}
	if !HasWarnings(fs) {
		t.Fatal("warnings expected")
	}
	fs = append(fs, Finding{Level: LevelError})
	if !HasErrors(fs) {
		t.Fatal("errors expected")
	}
}

func TestLevelAsLogLevel(t *testing.T) {
	if LevelError.AsLogLevel().String() != "ERROR" {
		t.Fatal("LevelError should map to LvlError")
	}
	if LevelWarn.AsLogLevel().String() != "WARN" {
		t.Fatal("LevelWarn should map to LvlWarn")
	}
	if LevelInfo.AsLogLevel().String() != "INFO" {
		t.Fatal("LevelInfo should map to LvlInfo")
	}
}

func contains(haystack, needle string) bool {
	return len(haystack) >= len(needle) && indexOf(haystack, needle) >= 0
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func stubPnputilLookPath(t *testing.T, path string, err error) {
	t.Helper()
	orig := pnputilLookPathFn
	pnputilLookPathFn = func(file string) (string, error) {
		if file != "pnputil" {
			t.Fatalf("pnputilLookPathFn called with %q, want pnputil", file)
		}
		return path, err
	}
	t.Cleanup(func() {
		pnputilLookPathFn = orig
	})
}

// stubIsElevated installs a deterministic answer for the B37 elevation
// seam. Restore is automatic via t.Cleanup.
func stubIsElevated(t *testing.T, elevated bool, err error) {
	t.Helper()
	orig := isElevatedFn
	isElevatedFn = func() (bool, error) {
		return elevated, err
	}
	t.Cleanup(func() {
		isElevatedFn = orig
	})
}

func TestCheckCleanupElevation_NonElevatedWarns(t *testing.T) {
	stubIsElevated(t, false, nil)
	cfg := happyAutoConfig()
	cfg.SingBox.Cleanup = config.CleanupAuto

	findings := checkCleanupElevation(cfg)

	if len(findings) != 1 {
		t.Fatalf("expected 1 finding, got %+v", findings)
	}
	f := findings[0]
	if f.Level != LevelWarn {
		t.Errorf("Level = %v, want warn", f.Level)
	}
	if f.Field != "singbox.cleanup" {
		t.Errorf("Field = %q, want singbox.cleanup", f.Field)
	}
	if !strings.Contains(f.Message, "not elevated") {
		t.Errorf("Message = %q, want elevation mention", f.Message)
	}
}

func TestCheckCleanupElevation_ElevatedSilent(t *testing.T) {
	stubIsElevated(t, true, nil)
	cfg := happyAutoConfig()
	cfg.SingBox.Cleanup = config.CleanupAuto

	if findings := checkCleanupElevation(cfg); len(findings) != 0 {
		t.Fatalf("elevated must not warn, got %+v", findings)
	}
}

func TestCheckCleanupElevation_CleanupOffSilent(t *testing.T) {
	stubIsElevated(t, false, nil)
	cfg := happyAutoConfig()
	cfg.SingBox.Cleanup = config.CleanupOff

	if findings := checkCleanupElevation(cfg); len(findings) != 0 {
		t.Fatalf("cleanup=off must not warn, got %+v", findings)
	}
}

func TestCheckCleanupElevation_UnknownStateSilent(t *testing.T) {
	stubIsElevated(t, false, errors.New("token query failed"))
	cfg := happyAutoConfig()
	cfg.SingBox.Cleanup = config.CleanupAuto

	if findings := checkCleanupElevation(cfg); len(findings) != 0 {
		t.Fatalf("unknown elevation state must not warn (don't guess), got %+v", findings)
	}
}

// stubScheduledTaskExists installs a deterministic answer for the
// scheduled-task seam. Restore is automatic via t.Cleanup.
func stubScheduledTaskExists(t *testing.T, exists bool) {
	t.Helper()
	orig := scheduledTaskExistsFn
	scheduledTaskExistsFn = func(name string) bool {
		if name != karingTunGuardTaskName {
			t.Fatalf("scheduledTaskExistsFn called with %q, want %q", name, karingTunGuardTaskName)
		}
		return exists
	}
	t.Cleanup(func() {
		scheduledTaskExistsFn = orig
	})
}

// karingProfileConfig builds a minimal valid config with one proxy-self-tun
// client of the given kind in the active profile. Used by the I.1 tests.
func karingProfileConfig(kind string) *config.Config {
	cfg := happyAutoConfig()
	cfg.Clients["self-tun"] = config.ClientSpec{
		RunBy: config.RunByUser,
		Type:  config.TypeProxy,
		Kind:  kind,
		Port:  10808,
	}
	cfg.Profiles["corp"] = []string{"ac-corp", "self-tun"}
	return cfg
}

func TestCheckKaringTunGuard_NoQualifyingClient(t *testing.T) {
	stubScheduledTaskExists(t, false)
	cfg := happyAutoConfig() // only ac-corp, kind: cisco — tunnel
	findings := checkKaringTunGuard(cfg, cfg.DefaultProfile)
	if len(findings) != 0 {
		t.Fatalf("tunnel-only profile should not warn, got %+v", findings)
	}
}

func TestCheckKaringTunGuard_KaringClientTaskMissing(t *testing.T) {
	stubScheduledTaskExists(t, false)
	cfg := karingProfileConfig(config.KindKaring)

	findings := checkKaringTunGuard(cfg, cfg.DefaultProfile)

	if len(findings) != 1 {
		t.Fatalf("karing+missing-task should emit one finding, got %+v", findings)
	}
	got := findings[0]
	if got.Level != LevelWarn {
		t.Errorf("Level = %v, want LevelWarn", got.Level)
	}
	if got.Field != "supervisor.karing_tun_guard" {
		t.Errorf("Field = %q, want supervisor.karing_tun_guard", got.Field)
	}
	if !contains(got.Message, "self-tun") {
		t.Errorf("Message should name the qualifying client, got %q", got.Message)
	}
	if !contains(got.Suggestion, "install-karing-guard.ps1") {
		t.Errorf("Suggestion should point to install script, got %q", got.Suggestion)
	}
}

func TestCheckKaringTunGuard_TaskRegisteredNoWarn(t *testing.T) {
	stubScheduledTaskExists(t, true)
	cfg := karingProfileConfig(config.KindKaring)

	findings := checkKaringTunGuard(cfg, cfg.DefaultProfile)

	if len(findings) != 0 {
		t.Fatalf("registered task should suppress warning, got %+v", findings)
	}
}

func TestCheckKaringTunGuard_AllProxySelfTunKindsWarn(t *testing.T) {
	stubScheduledTaskExists(t, false)
	for _, kind := range []string{config.KindKaring, config.KindV2rayN, config.KindHiddify, config.KindThrone, config.KindHapp} {
		t.Run(kind, func(t *testing.T) {
			cfg := karingProfileConfig(kind)
			findings := checkKaringTunGuard(cfg, cfg.DefaultProfile)
			if len(findings) != 1 {
				t.Fatalf("kind %q should warn once, got %+v", kind, findings)
			}
		})
	}
}

func TestCheckKaringTunGuard_NilConfigReturnsNil(t *testing.T) {
	orig := scheduledTaskExistsFn
	scheduledTaskExistsFn = func(name string) bool {
		t.Fatalf("scheduledTaskExistsFn must not be called for nil cfg")
		return false
	}
	t.Cleanup(func() { scheduledTaskExistsFn = orig })

	if findings := checkKaringTunGuard(nil, "any"); findings != nil {
		t.Fatalf("nil cfg should return nil, got %+v", findings)
	}
}

func TestCheckKaringTunGuard_UnknownProfileReturnsNil(t *testing.T) {
	stubScheduledTaskExists(t, false)
	cfg := karingProfileConfig(config.KindKaring)
	if findings := checkKaringTunGuard(cfg, "no-such-profile"); findings != nil {
		t.Fatalf("unknown profile should return nil, got %+v", findings)
	}
}

func TestCheckKaringTunGuard_EmptyProfileFallsBackToDefault(t *testing.T) {
	stubScheduledTaskExists(t, false)
	cfg := karingProfileConfig(config.KindKaring)
	findings := checkKaringTunGuard(cfg, "")
	if len(findings) != 1 {
		t.Fatalf("empty profile should fall back to DefaultProfile and warn, got %+v", findings)
	}
}

// TestCheckLoggingFileAbsolute — B70. Relative path emits WARN; absolute
// path / empty path emit nothing.
//
// In production applyDefaults stashes the raw user-supplied path in
// Logging.RawFile BEFORE absolutizing — so the WARN reflects original intent,
// not the post-Load absolute path. The check falls back to Logging.File when
// RawFile is empty (callers that build Config in-memory without Load).
func TestCheckLoggingFileAbsolute(t *testing.T) {
	cases := []struct {
		name     string
		path     string
		wantWarn bool
	}{
		{"empty no warn", "", false},
		{"absolute windows no warn", `C:\watchdog\watchdog.log`, false},
		{"relative warns", `./watchdog.log`, true},
		{"plain relative warns", `watchdog.log`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := happyAutoConfig()
			// Simulate the production flow: applyDefaults populates RawFile
			// with the original (possibly relative) path BEFORE absolutize.
			cfg.Logging.RawFile = tc.path
			cfg.Logging.File = tc.path
			findings := checkLoggingFileAbsolute(cfg)
			if tc.wantWarn {
				if len(findings) != 1 {
					t.Fatalf("expected one WARN, got %+v", findings)
				}
				f := findings[0]
				if f.Level != LevelWarn || f.Field != "logging.file" {
					t.Fatalf("unexpected finding shape: %+v", f)
				}
				if !contains(f.Message, "relative path") {
					t.Fatalf("message missing 'relative path': %q", f.Message)
				}
			} else if len(findings) != 0 {
				t.Fatalf("expected no findings, got %+v", findings)
			}
		})
	}
}

// B7: the generic partial-overlap case is aggregated - one finding per later
// rule listing every earlier overlapping rule, not one finding per pair.
func TestCheckRouteRuleOverlaps_PartialOverlapAggregated(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Routing.Rules = []config.RouteRule{
		{Match: config.RouteMatch{DomainSuffix: []string{".a.example", ".shared.example"}}, Outbound: "direct"},
		{Match: config.RouteMatch{DomainSuffix: []string{".b.example", ".shared.example"}}, Outbound: "via:ac-corp"},
		{Match: config.RouteMatch{DomainSuffix: []string{".c.example", ".shared.example"}}, Outbound: "via:karing"},
	}

	findings := checkRoutingPolicy(cfg, cfg.DefaultProfile)
	var overlapWarns []Finding
	for _, f := range findings {
		if f.Level == LevelWarn && strings.Contains(f.Message, "partially overlaps earlier") {
			overlapWarns = append(overlapWarns, f)
		}
	}
	// rules[1] overlaps rules[0]; rules[2] overlaps rules[0] AND rules[1] -
	// aggregated to exactly two findings (one per later rule), not three.
	if len(overlapWarns) != 2 {
		t.Fatalf("want 2 aggregated overlap warns, got %d: %+v", len(overlapWarns), overlapWarns)
	}
	last := overlapWarns[1]
	if !strings.Contains(last.Message, "routing.rules[0], routing.rules[1]") {
		t.Fatalf("aggregated finding must list both earlier rules: %q", last.Message)
	}
	if !strings.Contains(last.Message, "direct") || !strings.Contains(last.Message, "via:ac-corp") {
		t.Fatalf("aggregated finding must list distinct outbounds: %q", last.Message)
	}
}
