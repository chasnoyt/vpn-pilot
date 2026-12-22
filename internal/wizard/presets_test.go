package wizard

import (
	"testing"

	"singbox-watchdog/internal/config"
)

// fillPreset substitutes plausible values for every Variable field so the
// resulting ClientSpec is what would land on disk after a full preset-form
// walk. Shape-tests feed this into config validation.
func fillPreset(p Preset) config.ClientSpec {
	s := p.Template
	for _, f := range p.Variable {
		switch f {
		case FieldAdapter:
			s.Adapter = "TestAdapter"
		case FieldPort:
			s.Port = p.DefaultPort
			if s.Port == 0 {
				s.Port = 10808
			}
		case FieldPath:
			if p.BinaryKey != "" {
				s.Path = `C:\test\` + p.BinaryKey + `.exe`
			} else {
				s.Path = `C:\test\fake.exe`
			}
		case FieldProfileString:
			s.Profile = "TestProfile"
		case FieldHint:
			if s.Hint == "" {
				s.Hint = "manually entered hint"
			}
		}
	}
	return s
}

func TestPresets_EachPassesConfigValidation(t *testing.T) {
	for _, p := range Presets {
		p := p
		t.Run(p.ID, func(t *testing.T) {
			spec := fillPreset(p)
			cfg := &config.Config{
				Clients:        map[string]config.ClientSpec{p.DefaultName: spec},
				Profiles:       map[string][]string{"p": {p.DefaultName}},
				DefaultProfile: "p",
			}
			if _, err := cfg.ValidateClientsAndProfiles(); err != nil {
				t.Errorf("preset %q produced invalid ClientSpec: %v", p.ID, err)
			}
		})
	}
}

func TestPresets_VariableStartsWithClientName(t *testing.T) {
	for _, p := range Presets {
		if len(p.Variable) == 0 {
			t.Errorf("preset %q has empty Variable slice", p.ID)
			continue
		}
		if p.Variable[0] != FieldClientName {
			t.Errorf("preset %q: first Variable field must be FieldClientName, got %v",
				p.ID, p.Variable[0])
		}
	}
}

func TestPresets_TemplateHasRunByAndType(t *testing.T) {
	for _, p := range Presets {
		if p.Template.RunBy == "" || p.Template.Type == "" {
			t.Errorf("preset %q: Template must set run_by and type (got %q/%q)",
				p.ID, p.Template.RunBy, p.Template.Type)
		}
	}
}

func TestPresets_TunnelHasAdapterFieldAndProxyHasPort(t *testing.T) {
	for _, p := range Presets {
		hasAdapter, hasPort, hasPath := false, false, false
		for _, f := range p.Variable {
			switch f {
			case FieldAdapter:
				hasAdapter = true
			case FieldPort:
				hasPort = true
			case FieldPath:
				hasPath = true
			}
		}
		if p.Template.Type == config.TypeTunnel && !hasAdapter {
			t.Errorf("preset %q (tunnel): Variable must include FieldAdapter", p.ID)
		}
		if p.Template.Type == config.TypeProxy && !hasPort {
			t.Errorf("preset %q (proxy): Variable must include FieldPort", p.ID)
		}
		if p.Template.RunBy == config.RunByMaster && !hasPath {
			t.Errorf("preset %q (run_by=master): Variable must include FieldPath", p.ID)
		}
	}
}

func TestPresets_IDsUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range Presets {
		if seen[p.ID] {
			t.Errorf("duplicate preset ID %q", p.ID)
		}
		seen[p.ID] = true
	}
}

func TestFind_HitsAndMiss(t *testing.T) {
	if got := Find("anyconnect"); got == nil || got.ID != "anyconnect" {
		t.Errorf("Find(anyconnect) should return the preset, got %+v", got)
	}
	if got := Find("hiddify"); got == nil || got.ID != "hiddify" {
		t.Errorf("Find(hiddify) should return the preset, got %+v", got)
	}
	if got := Find("throne"); got == nil || got.ID != "throne" {
		t.Errorf("Find(throne) should return the preset, got %+v", got)
	}
	if got := Find("happ"); got == nil || got.ID != "happ" {
		t.Errorf("Find(happ) should return the preset, got %+v", got)
	}
	if got := Find("nonexistent"); got != nil {
		t.Errorf("Find(nonexistent) should return nil, got %+v", got)
	}
}

func TestPresets_DefaultClientColors(t *testing.T) {
	want := map[string]string{
		"anyconnect":      config.ClientColorGreen,
		"openvpn-gui":     config.ClientColorYellow,
		"openvpn-connect": config.ClientColorYellow,
		"v2rayn":          config.ClientColorBlue,
		"karing":          config.ClientColorBrightBlue,
		"throne":          config.ClientColorGreen,
		"happ":            config.ClientColorMagenta,
		"openvpn-cli":     config.ClientColorYellow,
	}
	for id, color := range want {
		p := Find(id)
		if p == nil {
			t.Fatalf("preset %q missing", id)
		}
		if p.Template.Color != color {
			t.Errorf("preset %q color = %q, want %q", id, p.Template.Color, color)
		}
	}
}

func TestPresets_OpenVPNUsesOperationalAdapterWatcher(t *testing.T) {
	for _, id := range []string{"openvpn-gui", "openvpn-connect", "openvpn-cli"} {
		p := Find(id)
		if p == nil {
			t.Fatalf("preset %q missing", id)
		}
		if !p.Template.AdapterWatcher {
			t.Fatalf("preset %q AdapterWatcher = false, want true", id)
		}
	}
}

func TestMatch_UnambiguousRunByType(t *testing.T) {
	p := Match(config.ClientSpec{RunBy: config.RunByMaster, Type: config.TypeTunnel})
	if p == nil || p.ID != "openvpn-cli" {
		t.Errorf("Match master/tunnel should return openvpn-cli, got %+v", p)
	}
}

func TestMatch_UserProxyAmbiguousByDefault(t *testing.T) {
	p := Match(config.ClientSpec{RunBy: config.RunByUser, Type: config.TypeProxy})
	if p != nil {
		t.Errorf("ambiguous user/proxy should return nil, got %+v", p)
	}
	p = Match(config.ClientSpec{
		RunBy: config.RunByUser, Type: config.TypeProxy,
		Hint: "Запустите Karing и проверьте SOCKS-порт.",
	})
	if p == nil || p.ID != "karing" {
		t.Errorf("hint-disambiguation should return karing, got %+v", p)
	}
}

func TestMatch_AmbiguousFallsBackToNilWithoutSignal(t *testing.T) {
	p := Match(config.ClientSpec{RunBy: config.RunByUser, Type: config.TypeTunnel})
	if p != nil {
		t.Errorf("ambiguous user/tunnel should return nil, got %+v", p)
	}
	p = Match(config.ClientSpec{RunBy: config.RunByUser, Type: config.TypeProxy})
	if p != nil {
		t.Errorf("ambiguous user/proxy should return nil, got %+v", p)
	}
}

func TestMatch_DisambiguatesByHintSubstring(t *testing.T) {
	p := Match(config.ClientSpec{
		RunBy: config.RunByUser, Type: config.TypeTunnel,
		Hint: "Запустите Cisco AnyConnect и подключитесь.",
	})
	if p == nil || p.ID != "anyconnect" {
		t.Errorf("hint-disambiguation should return anyconnect, got %+v", p)
	}
	p = Match(config.ClientSpec{
		RunBy: config.RunByUser, Type: config.TypeTunnel,
		Hint: "Запустите OpenVPN GUI.",
	})
	if p == nil || p.ID != "openvpn-gui" {
		t.Errorf("hint-disambiguation should return openvpn-gui, got %+v", p)
	}
}

func TestMatch_DisambiguatesOpenVPNCLIByArgs(t *testing.T) {
	p := Match(config.ClientSpec{
		RunBy: config.RunByMaster, Type: config.TypeTunnel,
		Args: []string{"--config", "home.ovpn", "--auth-user-pass", "creds.txt"},
	})
	if p == nil || p.ID != "openvpn-cli" {
		t.Errorf("args-disambiguation should return openvpn-cli, got %+v", p)
	}
}

func TestMatch_UnknownRunByType(t *testing.T) {
	if p := Match(config.ClientSpec{RunBy: "bogus", Type: "bogus"}); p != nil {
		t.Errorf("unknown run_by/type should return nil, got %+v", p)
	}
}

func TestMatch_RoundTripPerPreset(t *testing.T) {
	for _, p := range Presets {
		p := p
		t.Run(p.ID, func(t *testing.T) {
			spec := fillPreset(p)
			// openvpn-cli matches via --auth-user-pass; no other signal in spec.
			if p.ID == "openvpn-cli" {
				spec.Args = []string{"--config", spec.Profile, "--auth-user-pass", "creds.txt"}
			}
			got := Match(spec)
			if got == nil {
				t.Fatalf("Match returned nil for %q", p.ID)
			}
			if got.ID != p.ID {
				t.Errorf("Match round-trip: preset %q resolved to %q", p.ID, got.ID)
			}
		})
	}
}
