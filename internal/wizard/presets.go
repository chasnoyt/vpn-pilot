package wizard

import (
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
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
	Description  string
	DefaultName  string
	Template     config.ClientSpec
	Variable     []PresetField
	AdapterKinds []discover.AdapterKind // tunnel-picker filter; nil = any non-physical
	DefaultPort  int                    // proxy hint for port-picker
	BinaryKey    string                 // key into discover.FindBinaries()
}

// Presets is the MVP catalog. Declaration order = preset-picker rendering
// order. Adding a new preset: append here; tests enforce shape invariants.
var Presets = []Preset{
	{
		ID:          "anyconnect",
		Display:     "Cisco AnyConnect",
		Description: "Корпоративный VPN с OTP. Держишь сам в трее, supervisor проверяет адаптер.",
		DefaultName: "anyconnect",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeTunnel,
			Kind:      config.KindCisco,
			Color:     config.ClientColorGreen,
			Hint:      `Запустите Cisco AnyConnect и подключитесь к нужному профилю.`,
			WaitForUp: 60 * time.Second,
		},
		Variable:     []PresetField{FieldClientName, FieldAdapter, FieldProfileString, FieldHint, FieldKind, FieldAdvanced},
		AdapterKinds: []discover.AdapterKind{discover.KindAnyConnect},
	},
	{
		ID:          "openvpn-gui",
		Display:     "OpenVPN GUI",
		Description: "Ты запускаешь OpenVPN GUI в трее, supervisor проверяет TAP/Wintun-адаптер.",
		DefaultName: "openvpn",
		Template: config.ClientSpec{
			RunBy:          config.RunByUser,
			Type:           config.TypeTunnel,
			Kind:           config.KindOpenVPN,
			Color:          config.ClientColorYellow,
			Hint:           `Запустите OpenVPN GUI и подключитесь к нужному .ovpn профилю.`,
			AdapterWatcher: true,
			WaitForUp:      30 * time.Second,
		},
		Variable:     []PresetField{FieldClientName, FieldAdapter, FieldProfileString, FieldHint, FieldKind, FieldAdvanced},
		AdapterKinds: []discover.AdapterKind{discover.KindTAP, discover.KindOpenVPN},
	},
	{
		ID:          "openvpn-connect",
		Display:     "OpenVPN Connect",
		Description: "Официальный клиент OpenVPN Connect v3 (TAP или DCO адаптер). Держишь сам, supervisor проверяет адаптер.",
		DefaultName: "openvpn-connect",
		Template: config.ClientSpec{
			RunBy:          config.RunByUser,
			Type:           config.TypeTunnel,
			Kind:           config.KindOpenVPN,
			Color:          config.ClientColorYellow,
			Hint:           `Запустите OpenVPN Connect, импортируйте профиль и подключитесь.`,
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
		Description: "Прокси-клиент. Держишь сам, supervisor проверяет SOCKS-порт.",
		DefaultName: "v2rayn",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeProxy,
			Kind:      config.KindV2rayN,
			Color:     config.ClientColorBlue,
			Hint:      `Запустите v2rayN и убедитесь, что SOCKS-порт слушается.`,
			WaitForUp: 10 * time.Second,
		},
		Variable:    []PresetField{FieldClientName, FieldPort, FieldHint, FieldKind, FieldAdvanced},
		DefaultPort: 10808,
		BinaryKey:   discover.BinV2rayN,
	},
	{
		ID:          "karing",
		Display:     "Karing",
		Description: "GUI-прокси-клиент. Держишь сам, supervisor проверяет локальный порт.",
		DefaultName: "karing",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeProxy,
			Kind:      config.KindKaring,
			Color:     config.ClientColorBrightBlue,
			Hint:      `Запустите Karing в proxy/system-proxy mode: TUN выключен, rule-based proxy port 3067 включён.`,
			WaitForUp: 10 * time.Second,
		},
		Variable:    []PresetField{FieldClientName, FieldPort, FieldHint, FieldKind, FieldAdvanced},
		DefaultPort: 3067,
		BinaryKey:   discover.BinKaring,
	},
	{
		ID:          "hiddify",
		Display:     "Hiddify App",
		Description: "GUI-прокси на sing-box/Xray. Держишь сам, supervisor проверяет локальный mixed/SOCKS-порт.",
		DefaultName: "hiddify",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeProxy,
			Kind:      config.KindHiddify,
			Color:     config.ClientColorBlue,
			Hint:      `Запустите Hiddify App, подключите профиль и убедитесь, что локальный mixed/SOCKS-порт включён.`,
			WaitForUp: 10 * time.Second,
		},
		Variable:    []PresetField{FieldClientName, FieldPort, FieldHint, FieldKind, FieldAdvanced},
		DefaultPort: 2334,
		BinaryKey:   discover.BinHiddify,
	},
	{
		ID:          "throne",
		Display:     "Throne",
		Description: "GUI-прокси-клиент на sing-box, наследник Nekoray. Держишь сам, supervisor проверяет локальный SOCKS-порт.",
		DefaultName: "throne",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeProxy,
			Kind:      config.KindThrone,
			Color:     config.ClientColorGreen,
			Hint:      `Запустите Throne, подключите профиль и убедитесь, что локальный SOCKS-порт включён.`,
			WaitForUp: 10 * time.Second,
		},
		Variable:    []PresetField{FieldClientName, FieldPort, FieldHint, FieldKind, FieldAdvanced},
		DefaultPort: 2080,
		BinaryKey:   discover.BinThrone,
	},
	{
		ID:          "happ",
		Display:     "Happ",
		Description: "GUI-прокси на Xray. Держишь сам, supervisor проверяет локальный SOCKS-порт.",
		DefaultName: "happ",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeProxy,
			Kind:      config.KindHapp,
			Color:     config.ClientColorMagenta,
			Hint:      `Запустите Happ, подключите профиль и убедитесь, что локальный SOCKS-порт включён (TUN выключен).`,
			WaitForUp: 10 * time.Second,
		},
		Variable:    []PresetField{FieldClientName, FieldPort, FieldHint, FieldKind, FieldAdvanced},
		DefaultPort: 10808,
		BinaryKey:   discover.BinHapp,
	},
	{
		ID:          "amneziawg",
		Display:     "AmneziaWG",
		Description: "WireGuard-форк. Держишь сам, supervisor проверяет адаптер.",
		DefaultName: "amneziawg",
		Template: config.ClientSpec{
			RunBy:     config.RunByUser,
			Type:      config.TypeTunnel,
			Kind:      config.KindAmneziaWG,
			Color:     config.ClientColorCyan,
			Hint:      `Запустите AmneziaWG и подключите нужный туннель.`,
			WaitForUp: 15 * time.Second,
		},
		Variable:     []PresetField{FieldClientName, FieldAdapter, FieldHint, FieldKind, FieldAdvanced},
		AdapterKinds: []discover.AdapterKind{discover.KindWinTun, discover.KindUnknown},
		BinaryKey:    discover.BinAmneziaWG,
	},
	{
		ID:          "openvpn-cli",
		Display:     "OpenVPN CLI (saved creds)",
		Description: "openvpn.exe с --auth-user-pass <file>. Только для сохранённых creds: интерактивный логин зависнет.",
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
