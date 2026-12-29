package wizard

import (
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/i18n"
)

// PresetField identifies one editable slot shown to the user while filling
// out a preset. Order inside a Preset.Variable slice = rendering order in the
// form.
type PresetField int

const (
	FieldClientName    PresetField = iota // client map key + LogEntry.Client
	FieldAdapter                          // tunnel only: Windows adapter name
	FieldPort                             // proxy only: TCP port
	FieldPath                             // run_by=master only: binary path
	FieldProfileString                    // OpenVPN .ovpn / AnyConnect profile label
	FieldHint                             // localized hint (prefilled from Template)
	FieldAdvanced                         // wait_for_up / stop / adapter_watcher toggle
	FieldKind                             // diagnostic kind picker (doctor heuristics only)
)

// Preset is one entry in the built-in catalog. Template is the skeleton
// ClientSpec the wizard deep-copies before applying user input on the
// Variable fields.
type Preset struct {
	ID           string
	Display      string
	description  i18n.Message
	DefaultName  string
	Template     config.ClientSpec
	Variable     []PresetField
	AdapterKinds []discover.AdapterKind // tunnel-picker filter; nil = any non-physical
	DefaultPort  int                    // proxy hint for port-picker
	BinaryKey    string                 // key into discover.FindBinaries()
}

func (p Preset) localizedTemplate() config.ClientSpec {
	spec := p.Template
	spec.Hint = config.DisplayClientHint(spec.Hint)
	return spec
}

// Presets is the MVP catalog. Declaration order = preset-picker rendering
// order. Adding a new preset: append here; tests enforce shape invariants.
var Presets = []Preset{
	{
		ID:          "anyconnect",
		Display:     "Cisco AnyConnect",
		description: i18n.Message{Russian: "Корпоративный VPN с OTP. Держишь сам в трее, supervisor проверяет адаптер.", English: "Corporate VPN with one-time passwords. You manage the client, and VPN Pilot watches its adapter."},
		DefaultName: "anyconnect",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeTunnel,
			Kind:      config.KindCisco,
			Color:     config.ClientColorGreen,
			Hint:      config.PresetHint("anyconnect"),
			WaitForUp: 60 * time.Second,
		},
		Variable:     []PresetField{FieldClientName, FieldAdapter, FieldProfileString, FieldHint, FieldKind, FieldAdvanced},
		AdapterKinds: []discover.AdapterKind{discover.KindAnyConnect},
	},
	{
		ID:          "openvpn-gui",
		Display:     "OpenVPN GUI",
		description: i18n.Message{Russian: "Ты запускаешь OpenVPN GUI в трее, supervisor проверяет TAP/Wintun-адаптер.", English: "You run OpenVPN GUI in the system tray, and VPN Pilot watches its TAP or Wintun adapter."},
		DefaultName: "openvpn",
		Template: config.ClientSpec{
			RunBy:          config.RunByUser,
			Type:           config.TypeTunnel,
			Kind:           config.KindOpenVPN,
			Color:          config.ClientColorYellow,
			Hint:           config.PresetHint("openvpn-gui"),
			AdapterWatcher: true,
			WaitForUp:      30 * time.Second,
		},
		Variable:     []PresetField{FieldClientName, FieldAdapter, FieldProfileString, FieldHint, FieldKind, FieldAdvanced},
		AdapterKinds: []discover.AdapterKind{discover.KindTAP, discover.KindOpenVPN},
	},
	{
		ID:          "openvpn-connect",
		Display:     "OpenVPN Connect",
		description: i18n.Message{Russian: "Официальный клиент OpenVPN Connect v3 (TAP или DCO адаптер). Держишь сам, supervisor проверяет адаптер.", English: "Official OpenVPN Connect v3 client. You run it, and VPN Pilot watches its TAP or DCO adapter."},
		DefaultName: "openvpn-connect",
		Template: config.ClientSpec{
			RunBy:          config.RunByUser,
			Type:           config.TypeTunnel,
			Kind:           config.KindOpenVPN,
			Color:          config.ClientColorYellow,
			Hint:           config.PresetHint("openvpn-connect"),
			AdapterWatcher: true,
			WaitForUp:      45 * time.Second,
		},
		Variable:     []PresetField{FieldClientName, FieldAdapter, FieldProfileString, FieldHint, FieldKind, FieldAdvanced},
		AdapterKinds: []discover.AdapterKind{discover.KindTAP, discover.KindOpenVPN},
		BinaryKey:    discover.BinOpenVPN,
	},
	{
		ID:          "v2rayn",
		Display:     "v2rayN",
		description: i18n.Message{Russian: "Прокси-клиент. Держишь сам, supervisor проверяет SOCKS-порт.", English: "Proxy client. You run it, and VPN Pilot watches its SOCKS port."},
		DefaultName: "v2rayn",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeProxy,
			Kind:      config.KindV2rayN,
			Color:     config.ClientColorBlue,
			Hint:      config.PresetHint("v2rayn"),
			WaitForUp: 10 * time.Second,
		},
		Variable:    []PresetField{FieldClientName, FieldPort, FieldHint, FieldKind, FieldAdvanced},
		DefaultPort: 10808,
		BinaryKey:   discover.BinV2rayN,
	},
	{
		ID:          "karing",
		Display:     "Karing",
		description: i18n.Message{Russian: "GUI-прокси-клиент. Держишь сам, supervisor проверяет локальный порт.", English: "Desktop proxy client. You run it, and VPN Pilot watches its local proxy port."},
		DefaultName: "karing",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeProxy,
			Kind:      config.KindKaring,
			Color:     config.ClientColorBrightBlue,
			Hint:      config.PresetHint("karing"),
			WaitForUp: 10 * time.Second,
		},
		Variable:    []PresetField{FieldClientName, FieldPort, FieldHint, FieldKind, FieldAdvanced},
		DefaultPort: 3067,
		BinaryKey:   discover.BinKaring,
	},
	{
		ID:          "hiddify",
		Display:     "Hiddify App",
		description: i18n.Message{Russian: "GUI-прокси на sing-box/Xray. Держишь сам, supervisor проверяет локальный mixed/SOCKS-порт.", English: "Desktop proxy client based on sing-box or Xray. VPN Pilot watches its local mixed or SOCKS port."},
		DefaultName: "hiddify",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeProxy,
			Kind:      config.KindHiddify,
			Color:     config.ClientColorBlue,
			Hint:      config.PresetHint("hiddify"),
			WaitForUp: 10 * time.Second,
		},
		Variable:    []PresetField{FieldClientName, FieldPort, FieldHint, FieldKind, FieldAdvanced},
		DefaultPort: 2334,
		BinaryKey:   discover.BinHiddify,
	},
	{
		ID:          "throne",
		Display:     "Throne",
		description: i18n.Message{Russian: "GUI-прокси-клиент на sing-box, наследник Nekoray. Держишь сам, supervisor проверяет локальный SOCKS-порт.", English: "Desktop proxy client based on sing-box and a successor to Nekoray. VPN Pilot watches its local SOCKS port."},
		DefaultName: "throne",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeProxy,
			Kind:      config.KindThrone,
			Color:     config.ClientColorGreen,
			Hint:      config.PresetHint("throne"),
			WaitForUp: 10 * time.Second,
		},
		Variable:    []PresetField{FieldClientName, FieldPort, FieldHint, FieldKind, FieldAdvanced},
		DefaultPort: 2080,
		BinaryKey:   discover.BinThrone,
	},
	{
		ID:          "happ",
		Display:     "Happ",
		description: i18n.Message{Russian: "GUI-прокси на Xray. Держишь сам, supervisor проверяет локальный SOCKS-порт.", English: "Desktop proxy client based on Xray. VPN Pilot watches its local SOCKS port."},
		DefaultName: "happ",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeProxy,
			Kind:      config.KindHapp,
			Color:     config.ClientColorMagenta,
			Hint:      config.PresetHint("happ"),
			WaitForUp: 10 * time.Second,
		},
		Variable:    []PresetField{FieldClientName, FieldPort, FieldHint, FieldKind, FieldAdvanced},
		DefaultPort: 10808,
		BinaryKey:   discover.BinHapp,
	},
	{
		ID:          "amneziawg",
		Display:     "AmneziaWG",
		description: i18n.Message{Russian: "WireGuard-форк. Держишь сам, supervisor проверяет адаптер.", English: "WireGuard fork. You manage the client, and VPN Pilot watches its adapter."},
		DefaultName: "amneziawg",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeTunnel,
			Kind:      config.KindAmneziaWG,
			Color:     config.ClientColorCyan,
			Hint:      config.PresetHint("amneziawg"),
			WaitForUp: 15 * time.Second,
		},
		Variable:     []PresetField{FieldClientName, FieldAdapter, FieldHint, FieldKind, FieldAdvanced},
		AdapterKinds: []discover.AdapterKind{discover.KindWinTun, discover.KindUnknown},
		BinaryKey:    discover.BinAmneziaWG,
	},
	{
		ID:          "openvpn-cli",
		Display:     "OpenVPN CLI (saved creds)",
		description: i18n.Message{Russian: "openvpn.exe с --auth-user-pass <file>. Только для сохранённых creds: интерактивный логин зависнет.", English: "Runs openvpn.exe with --auth-user-pass <file>. Use saved credentials because interactive sign-in will stall."},
		DefaultName: "openvpn",
		Template: config.ClientSpec{
			RunBy:           config.RunByMaster,
			Type:            config.TypeTunnel,
			Kind:            config.KindOpenVPN,
			Color:           config.ClientColorYellow,
			Stop:            config.StopCtrlBreak,
			ShutdownTimeout: 10 * time.Second,
			AdapterWatcher:  true,
			WaitForUp:       45 * time.Second,
		},
		Variable:     []PresetField{FieldClientName, FieldPath, FieldProfileString, FieldAdapter, FieldKind, FieldAdvanced},
		AdapterKinds: []discover.AdapterKind{discover.KindTAP, discover.KindOpenVPN},
		BinaryKey:    discover.BinOpenVPN,
	},
}

// Find returns the Preset with the given ID, or nil.
func Find(id string) *Preset {
	for i := range Presets {
		if Presets[i].ID == id {
			return &Presets[i]
		}
	}
	return nil
}

// Match picks the preset that most likely produced spec. Best-effort
// disambiguation:
//  1. filter candidates by run_by+type;
//  2. if several remain, prefer one whose Display name appears in Hint —
//     the strongest signal, since run_by=user hints are user-visible Russian
//     strings prefilled from Template;
//  3. the OpenVPN-CLI preset is the only one passing --auth-user-pass, so
//     that flag in Args pins it;
//  4. for presets with a BinaryKey (v2rayN, Karing, Hiddify, Throne, Happ, AmneziaWG, openvpn-connect, openvpn-cli),
//     match on Path substring — real install paths nearly always contain
//     the client's canonical name.
//
// Returns nil when nothing fits or the signature stays ambiguous — callers
// should fall back to the Custom-client form.
func Match(spec config.ClientSpec) *Preset {
	var hits []*Preset
	for i := range Presets {
		p := &Presets[i]
		if p.Template.RunBy == spec.RunBy && p.Template.Type == spec.Type {
			hits = append(hits, p)
		}
	}
	switch len(hits) {
	case 0:
		return nil
	case 1:
		return hits[0]
	}
	for _, p := range hits {
		if spec.Hint != "" && strings.Contains(spec.Hint, p.Display) {
			return p
		}
	}
	for _, p := range hits {
		if p.ID != "openvpn-cli" {
			continue
		}
		for _, a := range spec.Args {
			if strings.Contains(a, "--auth-user-pass") {
				return p
			}
		}
	}
	if spec.Path != "" {
		pathLower := strings.ToLower(spec.Path)
		for _, p := range hits {
			if p.BinaryKey == "" {
				continue
			}
			if strings.Contains(pathLower, strings.ToLower(p.BinaryKey)) {
				return p
			}
		}
	}
	return nil
}
