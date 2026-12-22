package wizard

import (
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

func TestSkeleton_EmptySystem(t *testing.T) {
	sys := stubSystem()
	result := buildSkeleton(sys)
	if result.SingBoxPath != "" {
		t.Errorf("empty system: SingBoxPath = %q, want empty", result.SingBoxPath)
	}
	if len(result.Clients) != 0 {
		t.Errorf("empty system: got %d clients, want 0", len(result.Clients))
	}
}

func TestSkeleton_KaringAndAnyConnect(t *testing.T) {
	sys := stubSystem()
	sys.FindBinaries = func() map[string]discover.Binary {
		return map[string]discover.Binary{
			discover.BinKaring: {Kind: discover.BinKaring, Path: `C:\karing\karing.exe`},
		}
	}
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "Cisco AnyConnect", Kind: discover.KindAnyConnect},
		}
	}

	result := buildSkeleton(sys)

	if len(result.Clients) != 2 {
		t.Fatalf("expected 2 clients (karing + anyconnect), got %d: %+v", len(result.Clients), result.Clients)
	}

	// Find each by PresetID.
	presetIDs := make(map[string]skeletonClient)
	for _, c := range result.Clients {
		presetIDs[c.PresetID] = c
	}

	ac, ok := presetIDs["anyconnect"]
	if !ok {
		t.Error("expected anyconnect client")
	} else if ac.Adapter != "Cisco AnyConnect" {
		t.Errorf("anyconnect adapter = %q, want 'Cisco AnyConnect'", ac.Adapter)
	}

	kar, ok := presetIDs["karing"]
	if !ok {
		t.Error("expected karing client")
	} else if kar.Port != 3067 {
		t.Errorf("karing port = %d", kar.Port)
	}

	// Apply and verify profile.
	cfg := &config.Config{}
	result.Apply(cfg)

	if len(cfg.Clients) != 2 {
		t.Errorf("Apply: %d clients, want 2", len(cfg.Clients))
	}
	if cfg.DefaultProfile != "default" {
		t.Errorf("DefaultProfile = %q, want 'default'", cfg.DefaultProfile)
	}
	members := cfg.Profiles["default"]
	if len(members) != 2 {
		t.Errorf("profile 'default' has %d members, want 2", len(members))
	}
}

func TestSkeleton_BinaryProxyPresets(t *testing.T) {
	sys := stubSystem()
	sys.FindBinaries = func() map[string]discover.Binary {
		return map[string]discover.Binary{
			discover.BinV2rayN:  {Kind: discover.BinV2rayN, Path: `C:\v2rayN\v2rayN.exe`},
			discover.BinHiddify: {Kind: discover.BinHiddify, Path: `C:\Hiddify\Hiddify.exe`},
			discover.BinThrone:  {Kind: discover.BinThrone, Path: `C:\Throne\Throne.exe`},
			discover.BinHapp:    {Kind: discover.BinHapp, Path: `C:\Program Files\FlyFrogLLC\Happ\Happ.exe`},
		}
	}
	sys.ListeningPorts = func() []discover.Port {
		return []discover.Port{{Port: 2334, PID: 42, ProcessName: "hiddify"}}
	}

	result := buildSkeleton(sys)
	byPreset := make(map[string]skeletonClient)
	for _, c := range result.Clients {
		byPreset[c.PresetID] = c
	}

	for _, id := range []string{"v2rayn", "hiddify", "throne", "happ"} {
		if _, ok := byPreset[id]; !ok {
			t.Fatalf("expected %s binary proxy preset, got %+v", id, result.Clients)
		}
	}
	if byPreset["v2rayn"].Port != 10808 || byPreset["hiddify"].Port != 2334 || byPreset["throne"].Port != 2080 || byPreset["happ"].Port != 10808 {
		t.Fatalf("unexpected proxy ports: %+v", byPreset)
	}
	if !byPreset["hiddify"].Active || byPreset["v2rayn"].Active || byPreset["throne"].Active || byPreset["happ"].Active {
		t.Fatalf("only hiddify should be active from listening-port evidence: %+v", byPreset)
	}
}

func TestSkeleton_Apply_SingBoxPath(t *testing.T) {
	sys := stubSystem()
	sys.FindBinaries = func() map[string]discover.Binary {
		return map[string]discover.Binary{
			discover.BinSingBox: {Kind: discover.BinSingBox, Path: `C:\sing-box\sing-box.exe`},
		}
	}

	result := buildSkeleton(sys)

	if result.SingBoxPath != `C:\sing-box\sing-box.exe` {
		t.Errorf("SingBoxPath = %q, want 'C:\\sing-box\\sing-box.exe'", result.SingBoxPath)
	}

	cfg := &config.Config{}
	result.Apply(cfg)
	if cfg.SingBox.Path != `C:\sing-box\sing-box.exe` {
		t.Errorf("cfg.SingBox.Path = %q after Apply", cfg.SingBox.Path)
	}
}

func TestSkeleton_OnlyOneClientPerPreset(t *testing.T) {
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "AnyConnect1", Kind: discover.KindAnyConnect},
			{Name: "AnyConnect2", Kind: discover.KindAnyConnect},
		}
	}

	result := buildSkeleton(sys)

	var acCount int
	for _, c := range result.Clients {
		if c.PresetID == "anyconnect" {
			acCount++
		}
	}
	if acCount != 1 {
		t.Errorf("expected 1 anyconnect client (first match wins), got %d", acCount)
	}
}

// TestSkeleton_AnyConnect_BinaryFallback verifies that when vpncli.exe is found
// but no AnyConnect adapter is present (VPN not connected), the skeleton still
// adds an anyconnect client with an empty Adapter field.
func TestSkeleton_AnyConnect_BinaryFallback(t *testing.T) {
	sys := stubSystem()
	sys.FindBinaries = func() map[string]discover.Binary {
		return map[string]discover.Binary{
			discover.BinAnyConnect: {Kind: discover.BinAnyConnect, Path: `C:\Program Files (x86)\Cisco\Cisco Secure Client\vpncli.exe`},
		}
	}
	// No adapters — VPN is installed but not connected.
	sys.Adapters = func() []discover.Adapter { return nil }

	result := buildSkeleton(sys)

	if len(result.Clients) != 1 {
		t.Fatalf("expected 1 anyconnect client via binary fallback, got %d: %+v", len(result.Clients), result.Clients)
	}
	c := result.Clients[0]
	if c.PresetID != "anyconnect" {
		t.Errorf("PresetID = %q, want anyconnect", c.PresetID)
	}
	if c.Adapter != "" {
		t.Errorf("Adapter = %q, want empty (not connected)", c.Adapter)
	}
}

func TestSkeleton_ApplyValidSkipsIncompleteBinaryFallback(t *testing.T) {
	sr := skeletonResult{
		Clients: []skeletonClient{{
			PresetID: "anyconnect",
			Name:     "anyconnect",
		}},
	}
	cfg := &config.Config{}

	summary := sr.ApplyValid(cfg)

	if len(summary.Clients) != 0 {
		t.Fatalf("ApplyValid should not add incomplete clients, got %v", summary.Clients)
	}
	if len(summary.Skipped) != 1 || summary.Skipped[0] != "anyconnect" {
		t.Fatalf("Skipped = %v, want [anyconnect]", summary.Skipped)
	}
	if len(cfg.Clients) != 0 || len(cfg.Profiles) != 0 || cfg.DefaultProfile != "" {
		t.Fatalf("incomplete auto-init should leave clients/profiles empty: %+v", cfg)
	}
}

func TestSkeleton_AppendValidPreservesExistingProfile(t *testing.T) {
	sr := skeletonResult{
		Clients: []skeletonClient{{
			PresetID: "karing",
			Name:     "karing",
			Path:     `C:\karing\karing.exe`,
			Port:     3067,
			Active:   true,
		}},
	}
	cfg := &config.Config{
		Clients:        map[string]config.ClientSpec{"ac": {RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "Cisco"}},
		Profiles:       map[string][]string{"corp": []string{"ac"}},
		DefaultProfile: "corp",
	}

	summary := sr.AppendValid(cfg)

	if len(summary.Clients) != 1 || summary.Clients[0] != "karing" {
		t.Fatalf("Clients = %v, want [karing]", summary.Clients)
	}
	members := cfg.Profiles["corp"]
	if len(members) != 2 || members[0] != "ac" || members[1] != "karing" {
		t.Fatalf("corp members = %v, want [ac karing]", members)
	}
}

func TestSkeleton_AppendValidPinsImplicitDefaultBeforeAddingTunnel(t *testing.T) {
	sr := skeletonResult{
		Clients: []skeletonClient{{
			PresetID: "openvpn-gui",
			Name:     "openvpn",
			Adapter:  "OpenVPN TAP-Windows6",
			Active:   true,
		}},
	}
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
		},
		Profiles:       map[string][]string{"default": []string{"karing"}},
		DefaultProfile: "default",
	}

	summary := sr.AppendValid(cfg)

	if len(summary.Clients) != 1 || summary.Clients[0] != "openvpn" {
		t.Fatalf("Clients = %v, want [openvpn]", summary.Clients)
	}
	if cfg.Routing.Default != "via:karing" {
		t.Fatalf("Routing.Default = %q, want via:karing to preserve existing default route", cfg.Routing.Default)
	}
	if !cfg.Clients["openvpn"].AdapterWatcher {
		t.Fatalf("auto-appended OpenVPN should use adapter_watcher=true: %+v", cfg.Clients["openvpn"])
	}
}

func TestSkeleton_AppendValidKeepsExplicitDefault(t *testing.T) {
	sr := skeletonResult{
		Clients: []skeletonClient{{
			PresetID: "openvpn-gui",
			Name:     "openvpn",
			Adapter:  "OpenVPN TAP-Windows6",
			Active:   true,
		}},
	}
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {RunBy: config.RunByUser, Type: config.TypeProxy, Kind: config.KindKaring, Port: 3067},
		},
		Profiles:       map[string][]string{"default": []string{"karing"}},
		DefaultProfile: "default",
		Routing:        config.Routing{Default: "direct"},
	}

	_ = sr.AppendValid(cfg)

	if cfg.Routing.Default != "direct" {
		t.Fatalf("explicit Routing.Default changed to %q", cfg.Routing.Default)
	}
}

func TestAutoAppendValidWithSystemUsesProvidedSystem(t *testing.T) {
	sys := stubSystem()
	sys.ListeningPorts = func() []discover.Port {
		return []discover.Port{{Port: 3067, PID: 42, ProcessName: "karing"}}
	}
	sys.FindBinaries = func() map[string]discover.Binary {
		return map[string]discover.Binary{
			discover.BinKaring: {Kind: discover.BinKaring, Path: `C:\karing\karing.exe`},
		}
	}
	cfg := &config.Config{}

	summary := AutoAppendValidWithSystem(cfg, sys)

	if len(summary.Clients) != 1 || summary.Clients[0] != "karing" {
		t.Fatalf("Clients = %v, want [karing]", summary.Clients)
	}
	if cfg.Clients["karing"].Port != 3067 {
		t.Fatalf("karing spec = %+v, want snapshot port", cfg.Clients["karing"])
	}
}

// TestSkeleton_AnyConnect_AdapterWinsOverBinary verifies that when both the
// adapter and binary are present (VPN connected), the adapter name is used.
func TestSkeleton_AnyConnect_AdapterWinsOverBinary(t *testing.T) {
	sys := stubSystem()
	sys.FindBinaries = func() map[string]discover.Binary {
		return map[string]discover.Binary{
			discover.BinAnyConnect: {Kind: discover.BinAnyConnect, Path: `C:\Program Files (x86)\Cisco\Cisco Secure Client\vpncli.exe`},
		}
	}
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "Cisco Secure Client", Kind: discover.KindAnyConnect},
		}
	}

	result := buildSkeleton(sys)

	if len(result.Clients) != 1 {
		t.Fatalf("expected 1 anyconnect client, got %d: %+v", len(result.Clients), result.Clients)
	}
	c := result.Clients[0]
	if c.Adapter != "Cisco Secure Client" {
		t.Errorf("Adapter = %q, want 'Cisco Secure Client' (adapter takes priority)", c.Adapter)
	}
}

func TestSkeleton_Apply_KaringPort(t *testing.T) {
	sys := stubSystem()
	sys.FindBinaries = func() map[string]discover.Binary {
		return map[string]discover.Binary{
			discover.BinKaring: {Kind: discover.BinKaring, Path: `C:\karing\karing.exe`},
		}
	}

	result := buildSkeleton(sys)
	cfg := &config.Config{}
	result.Apply(cfg)

	spec, ok := cfg.Clients["karing"]
	if !ok {
		t.Fatal("karing client not found in cfg.Clients")
	}
	if spec.Port != 3067 {
		t.Errorf("karing port = %d, want 3067", spec.Port)
	}
	if spec.RunBy != config.RunByUser {
		t.Errorf("karing run_by = %q, want user", spec.RunBy)
	}
	if spec.Path != "" {
		t.Errorf("auto Karing should not keep a launch path for run_by=user, got %q", spec.Path)
	}
}

func TestSkeleton_AutoSelectedSkipsOpenVPNDown(t *testing.T) {
	sr := skeletonResult{Clients: []skeletonClient{{
		PresetID: "openvpn-gui",
		Name:     "openvpn",
		Adapter:  "OpenVPN TAP-Windows6",
		Active:   false,
	}}}
	cfg := &config.Config{}

	summary := sr.ApplyAutoSelected(cfg)

	if len(summary.Clients) != 0 {
		t.Fatalf("inactive OpenVPN should not be auto-added, got %v", summary.Clients)
	}
	if len(summary.Skipped) != 1 || summary.Skipped[0] != "openvpn" {
		t.Fatalf("Skipped = %v, want [openvpn]", summary.Skipped)
	}
	if len(cfg.Clients) != 0 || len(cfg.Profiles) != 0 {
		t.Fatalf("inactive OpenVPN mutated cfg: %+v", cfg)
	}
}

func TestSkeleton_ApplySelectedAddsUserSelectedOpenVPNDown(t *testing.T) {
	sr := skeletonResult{Clients: []skeletonClient{{
		PresetID: "openvpn-gui",
		Name:     "openvpn",
		Adapter:  "OpenVPN TAP-Windows6",
		Active:   false,
	}}}
	cfg := &config.Config{}

	summary := sr.ApplySelected(cfg, []string{"openvpn"})

	if len(summary.Clients) != 1 || summary.Clients[0] != "openvpn" {
		t.Fatalf("Clients = %v, want [openvpn]", summary.Clients)
	}
	if cfg.DefaultProfile != "default" || len(cfg.Profiles["default"]) != 1 {
		t.Fatalf("profile not initialized from selected OpenVPN: %+v", cfg)
	}
	if !cfg.Clients["openvpn"].AdapterWatcher {
		t.Fatalf("selected OpenVPN should use adapter_watcher=true: %+v", cfg.Clients["openvpn"])
	}
}

func TestSkeleton_AmneziaDoesNotStealKaringTUNAdapter(t *testing.T) {
	sys := stubSystem()
	sys.FindBinaries = func() map[string]discover.Binary {
		return map[string]discover.Binary{
			discover.BinAmneziaWG: {Kind: discover.BinAmneziaWG, Path: `C:\Program Files\AmneziaVPN\maintenancetool.exe`},
		}
	}
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{{Name: "Karing TUN Network Adapter", Kind: discover.KindWinTun, Up: true}}
	}

	result := buildSkeleton(sys)

	for _, c := range result.Clients {
		if c.PresetID == "amneziawg" {
			t.Fatalf("amneziawg should not be inferred from Karing adapter: %+v", result.Clients)
		}
	}
}

func TestSkeleton_AmneziaUsesOnlyMatchingAdapterAsUserClient(t *testing.T) {
	sys := stubSystem()
	sys.Adapters = func() []discover.Adapter {
		return []discover.Adapter{{Name: "AmneziaWG Tunnel", Kind: discover.KindWinTun, Up: true}}
	}

	result := buildSkeleton(sys)
	cfg := &config.Config{}
	summary := result.ApplyValid(cfg)

	if len(summary.Clients) != 1 || summary.Clients[0] != "amneziawg" {
		t.Fatalf("Clients = %v, want [amneziawg]", summary.Clients)
	}
	spec := cfg.Clients["amneziawg"]
	if spec.RunBy != config.RunByUser || spec.Adapter != "AmneziaWG Tunnel" {
		t.Fatalf("amneziawg spec = %+v, want user tunnel on matching adapter", spec)
	}
}

// B22: discovery must not add a second client for an adapter an existing
// client already claims (auto-"openvpn" duplicating a hand-written client).
func TestAppendValid_SkipsAdapterAlreadyOwned(t *testing.T) {
	sr := skeletonResult{Clients: []skeletonClient{{
		PresetID: "openvpn-gui",
		Name:     "openvpn",
		Adapter:  "OpenVPN TAP-Windows6",
		Active:   true,
	}}}
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"ovpn-corp": {RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "openvpn tap-windows6"},
		},
		Profiles:       map[string][]string{"default": {"ovpn-corp"}},
		DefaultProfile: "default",
	}

	summary := sr.AppendValid(cfg)

	if _, exists := cfg.Clients["openvpn"]; exists {
		t.Fatal("duplicate-adapter client must not be added")
	}
	if len(summary.Clients) != 0 {
		t.Fatalf("Clients = %v, want empty", summary.Clients)
	}
	if len(summary.Duplicates) != 1 || !strings.Contains(summary.Duplicates[0], "ovpn-corp") {
		t.Fatalf("Duplicates = %v, want attribution to ovpn-corp", summary.Duplicates)
	}
	if got := cfg.Profiles["default"]; len(got) != 1 || got[0] != "ovpn-corp" {
		t.Fatalf("profile mutated: %v", got)
	}
}

func TestAppendValid_AddsClientWithFreeAdapter(t *testing.T) {
	sr := skeletonResult{Clients: []skeletonClient{{
		PresetID: "openvpn-gui",
		Name:     "openvpn",
		Adapter:  "OpenVPN TAP-Windows6",
		Active:   true,
	}}}
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"ac-corp": {RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "Ethernet 2"},
		},
		Profiles:       map[string][]string{"default": {"ac-corp"}},
		DefaultProfile: "default",
	}

	summary := sr.AppendValid(cfg)

	if _, exists := cfg.Clients["openvpn"]; !exists {
		t.Fatalf("free-adapter client must be added; summary=%+v", summary)
	}
	if len(summary.Duplicates) != 0 {
		t.Fatalf("Duplicates = %v, want empty", summary.Duplicates)
	}
}
