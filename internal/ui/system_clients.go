package ui

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"singbox-watchdog/internal/clientmeta"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/vpnconfig"
	"singbox-watchdog/internal/wizard"
)

const (
	systemClientRefreshInterval          = 10 * time.Second
	systemClientUnfocusedRefreshInterval = 30 * time.Second
	systemClientKeyIdleDelay             = 3 * time.Second
)

type systemClientStatus int

const (
	systemClientUnknown systemClientStatus = iota
	systemClientMissing
	systemClientConfigured
	systemClientInstalled
	systemClientPresent
	systemClientRunning
)

type systemClientRow struct {
	Key          string
	Name         string
	RunBy        string
	Type         string
	Kind         string
	Color        string
	Status       systemClientStatus
	Signals      []string
	ConfigNames  []string
	ConfigActive bool
}

type systemClientDiscoverySnapshot struct {
	adapters    []discover.Adapter
	ports       []discover.Port
	binaries    map[string]discover.Binary
	vpnProfiles []vpnconfig.Profile
}

func (s systemClientDiscoverySnapshot) rows(cfg *config.Config) []systemClientRow {
	return buildSystemClientRows(cfg, s.adapters, s.ports, s.binaries)
}

func (s systemClientDiscoverySnapshot) wizardSystem() wizard.System {
	return wizard.System{
		Adapters: func() []discover.Adapter {
			return append([]discover.Adapter(nil), s.adapters...)
		},
		FindBinaries: func() map[string]discover.Binary {
			out := make(map[string]discover.Binary, len(s.binaries))
			for k, v := range s.binaries {
				out[k] = v
			}
			return out
		},
		ListeningPorts: func() []discover.Port {
			return append([]discover.Port(nil), s.ports...)
		},
	}
}

var probeSystemClientsFn = probeSystemClients

func refreshSystemClientsCmd(cfg *config.Config) tea.Cmd {
	return func() tea.Msg {
		start := time.Now()
		snapshot := probeSystemClientsFn()
		return systemClientsMsg{rows: snapshot.rows(cfg), snapshot: snapshot, at: time.Now(), duration: time.Since(start)}
	}
}

func probeSystemClients() systemClientDiscoverySnapshot {
	return systemClientDiscoverySnapshot{
		adapters:    discover.Adapters(),
		ports:       discover.ListeningPorts(),
		binaries:    discover.StartupBinaries(),
		vpnProfiles: vpnconfig.Discover(),
	}
}

func buildSystemClientRows(cfg *config.Config, adapters []discover.Adapter, ports []discover.Port, binaries map[string]discover.Binary) []systemClientRow {
	rows := make([]systemClientRow, 0, len(wizard.Presets)+len(configClients(cfg)))
	byKey := make(map[string]int)

	for _, p := range wizard.Presets {
		row := rowFromPreset(p, adapters, ports, binaries)
		if row.Status == systemClientUnknown {
			continue
		}
		if idx, ok := byKey[row.Key]; ok {
			rows[idx] = mergeSystemClientRows(rows[idx], row)
			continue
		}
		byKey[row.Key] = len(rows)
		rows = append(rows, row)
	}

	for name, spec := range configClients(cfg) {
		key := configMergeKey(name, spec)
		idx, ok := byKey[key]
		if !ok {
			idx = len(rows)
			byKey[key] = idx
			rows = append(rows, systemClientRow{
				Key:    key,
				Name:   name,
				RunBy:  systemClientRunByLabel(spec.RunBy),
				Type:   spec.Type,
				Kind:   config.NormalizeKind(spec.Kind),
				Color:  spec.Color,
				Status: systemClientConfigured,
			})
		}
		row := rows[idx]
		row.ConfigNames = appendUnique(row.ConfigNames, name)
		if row.RunBy == "" {
			row.RunBy = systemClientRunByLabel(spec.RunBy)
		}
		if row.Type == "" {
			row.Type = spec.Type
		}
		if row.Kind == "" {
			row.Kind = config.NormalizeKind(spec.Kind)
		}
		if row.Color == "" {
			row.Color = spec.Color
		}
		row.Signals = append(row.Signals, configuredSignals(spec, adapters, ports)...)
		row.Status = maxSystemClientStatus(row.Status, configuredStatus(spec, adapters, ports))
		rows[idx] = row
	}

	for i := range rows {
		sort.Strings(rows[i].ConfigNames)
		rows[i].Signals = compactSignals(rows[i].Signals)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Status != rows[j].Status {
			return rows[i].Status > rows[j].Status
		}
		return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name)
	})
	return rows
}

func configClients(cfg *config.Config) map[string]config.ClientSpec {
	if cfg == nil || len(cfg.Clients) == 0 {
		return nil
	}
	return cfg.Clients
}

func rowFromPreset(p wizard.Preset, adapters []discover.Adapter, ports []discover.Port, binaries map[string]discover.Binary) systemClientRow {
	kind := config.NormalizeKind(p.Template.Kind)
	row := systemClientRow{
		Key:   kindTypeMergeKey(p.Template.Type, kind, p.Display),
		Name:  displayNameForKind(kind, p.Display),
		RunBy: systemClientRunByLabel(p.Template.RunBy),
		Type:  p.Template.Type,
		Kind:  kind,
		Color: p.Template.Color,
	}
	if binKey := binaryKeyForPreset(p); binKey != "" {
		if b := binaries[binKey]; b.Path != "" {
			row.Signals = append(row.Signals, "binary "+filepath.Base(b.Path))
			row.Status = maxSystemClientStatus(row.Status, systemClientInstalled)
		}
	}
	for _, a := range matchingPresetAdapters(p, adapters) {
		status := "down"
		if a.Up || strings.EqualFold(a.Status, "up") {
			status = "up"
			row.Status = maxSystemClientStatus(row.Status, systemClientRunning)
		} else {
			row.Status = maxSystemClientStatus(row.Status, systemClientPresent)
		}
		row.Signals = append(row.Signals, fmt.Sprintf("adapter %s %s", a.Name, status))
	}
	for _, port := range matchingPresetPorts(p, ports) {
		proc := port.ProcessName
		if proc == "" {
			proc = fmt.Sprintf("pid %d", port.PID)
		}
		row.Signals = append(row.Signals, fmt.Sprintf("port %d %s", port.Port, proc))
		// For tunnel kinds an open port (Cisco csc_vpnagent IPC socket,
		// OpenVPN management interface, etc.) belongs to the BACKGROUND
		// service — it does NOT prove an active tunnel. The adapter must
		// be Up for that; if it isn't, the helper port can sit there for
		// hours while the GUI says "Ready to connect" (B86). Without this
		// gate Cisco AnyConnect was reported as "running" with the signal
		// "adapter Ethernet 2 down; runtime watcher up" — a contradictory
		// state. Proxy kinds (Karing SOCKS, etc.) keep the previous
		// behaviour: the listener IS the service, so port up = running.
		promoted := systemClientPresent
		if p.Template.Type == config.TypeProxy {
			promoted = systemClientRunning
		}
		row.Status = maxSystemClientStatus(row.Status, promoted)
	}
	return row
}

func binaryKeyForPreset(p wizard.Preset) string {
	if p.BinaryKey != "" {
		return p.BinaryKey
	}
	switch config.NormalizeKind(p.Template.Kind) {
	case config.KindCisco:
		return discover.BinAnyConnect
	case config.KindOpenVPN:
		return discover.BinOpenVPN
	case config.KindV2rayN:
		return discover.BinV2rayN
	case config.KindKaring:
		return discover.BinKaring
	case config.KindHiddify:
		return discover.BinHiddify
	case config.KindThrone:
		return discover.BinThrone
	case config.KindHapp:
		return discover.BinHapp
	case config.KindAmneziaWG:
		return discover.BinAmneziaWG
	}
	return ""
}

func presetMergeKey(p wizard.Preset) string {
	return kindTypeMergeKey(p.Template.Type, config.NormalizeKind(p.Template.Kind), p.Display)
}

func configMergeKey(name string, spec config.ClientSpec) string {
	kind := config.NormalizeKind(spec.Kind)
	if kind == config.KindGeneric {
		return "config:" + name
	}
	return kindTypeMergeKey(spec.Type, kind, name)
}

func kindTypeMergeKey(typ, kind, fallback string) string {
	if typ != "" && kind != "" && kind != config.KindGeneric {
		return typ + ":" + kind
	}
	return "known:" + strings.ToLower(fallback)
}

func displayNameForKind(kind, fallback string) string {
	switch kind {
	case config.KindCisco:
		return "Cisco AnyConnect"
	case config.KindOpenVPN:
		return "OpenVPN"
	case config.KindV2rayN:
		return "v2rayN"
	case config.KindKaring:
		return "Karing"
	case config.KindHiddify:
		return "Hiddify App"
	case config.KindThrone:
		return "Throne"
	case config.KindHapp:
		return "Happ"
	case config.KindAmneziaWG:
		return "AmneziaWG"
	}
	return fallback
}

func mergeSystemClientRows(base, next systemClientRow) systemClientRow {
	base.RunBy = mergeCSVish(base.RunBy, next.RunBy)
	base.Type = mergeCSVish(base.Type, next.Type)
	base.Signals = append(base.Signals, next.Signals...)
	base.ConfigNames = append(base.ConfigNames, next.ConfigNames...)
	base.Status = maxSystemClientStatus(base.Status, next.Status)
	if base.Kind == "" {
		base.Kind = next.Kind
	}
	if base.Color == "" {
		base.Color = next.Color
	}
	if base.Name == "" {
		base.Name = next.Name
	}
	return base
}

func mergeCSVish(a, b string) string {
	items := make(map[string]bool)
	var out []string
	add := func(s string) {
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if part == "" || items[part] {
				continue
			}
			items[part] = true
			out = append(out, part)
		}
	}
	add(a)
	add(b)
	return strings.Join(out, ",")
}

func systemClientRunByLabel(runBy string) string {
	switch config.NormalizeRunBy(runBy) {
	case config.RunByUser:
		return config.RunByUser
	case config.RunByMaster:
		return "watchdog"
	case config.RunByCLI:
		return config.RunByCLI
	default:
		return strings.TrimSpace(runBy)
	}
}

func matchingPresetAdapters(p wizard.Preset, adapters []discover.Adapter) []discover.Adapter {
	if p.Template.Type != config.TypeTunnel {
		return nil
	}
	var out []discover.Adapter
	for _, a := range adapters {
		if adapterMatchesPreset(p, a) {
			out = append(out, a)
		}
	}
	return out
}

func adapterMatchesPreset(p wizard.Preset, a discover.Adapter) bool {
	text := strings.ToLower(a.Name + " " + a.Description)
	kind := config.NormalizeKind(p.Template.Kind)
	switch kind {
	case config.KindCisco:
		return a.Kind == discover.KindAnyConnect || strings.Contains(text, "anyconnect") || strings.Contains(text, "cisco secure client")
	case config.KindOpenVPN:
		return a.Kind == discover.KindOpenVPN || a.Kind == discover.KindTAP || strings.Contains(text, "openvpn")
	case config.KindAmneziaWG:
		// No bare "wireguard" needle: the WireGuard driver description
		// ("WireGuard Tunnel") is shared by every Wintun/WG-NT consumer
		// (Yggdrasil, Mullvad, NetBird, …) and is not evidence of AmneziaWG.
		// A live Yggdrasil adapter used to promote this row to "running"
		// while AmneziaVPN-service was stopped. Real AmneziaWG tunnels are
		// still caught here via the "AmneziaWG Tunnel" driver description,
		// and configured clients are watched by exact adapter name anyway.
		return strings.Contains(text, "amnezia")
	}
	for _, k := range p.AdapterKinds {
		if k != discover.KindUnknown && a.Kind == k {
			return true
		}
	}
	return false
}

func matchingPresetPorts(p wizard.Preset, ports []discover.Port) []discover.Port {
	if p.Template.Type != config.TypeProxy {
		return nil
	}
	defaultPort := p.DefaultPort
	kind := config.NormalizeKind(p.Template.Kind)
	processNeedle := strings.ToLower(kind)
	var out []discover.Port
	for _, port := range ports {
		process := strings.ToLower(port.ProcessName)
		// DefaultPort attribution loses to a process name that already names a
		// different proxy client — v2rayN and Happ both default to 10808.
		if defaultPort > 0 && port.Port == defaultPort &&
			!clientmeta.ProcessIdentifiesOtherProxyKind(port.ProcessName, kind) {
			out = append(out, port)
			continue
		}
		if processNeedle != config.KindGeneric && processNeedle != "" && strings.Contains(process, processNeedle) {
			out = append(out, port)
		}
	}
	return out
}

func configuredStatus(spec config.ClientSpec, adapters []discover.Adapter, ports []discover.Port) systemClientStatus {
	switch spec.Type {
	case config.TypeTunnel:
		if a, ok := findAdapterIn(spec.Adapter, adapters); ok {
			if a.Up || strings.EqualFold(a.Status, "up") {
				return systemClientRunning
			}
			return systemClientPresent
		}
		return systemClientMissing
	case config.TypeProxy:
		if _, ok := findPortIn(spec.Port, ports); ok {
			return systemClientRunning
		}
		return systemClientMissing
	}
	return systemClientConfigured
}

func configuredSignals(spec config.ClientSpec, adapters []discover.Adapter, ports []discover.Port) []string {
	switch spec.Type {
	case config.TypeTunnel:
		if spec.Adapter == "" {
			return nil
		}
		if a, ok := findAdapterIn(spec.Adapter, adapters); ok {
			status := "down"
			if a.Up || strings.EqualFold(a.Status, "up") {
				status = "up"
			}
			return []string{fmt.Sprintf("watch adapter %s %s", a.Name, status)}
		}
		return []string{"watch adapter " + spec.Adapter + " missing"}
	case config.TypeProxy:
		if spec.Port <= 0 {
			return nil
		}
		if p, ok := findPortIn(spec.Port, ports); ok {
			proc := p.ProcessName
			if proc == "" {
				proc = fmt.Sprintf("pid %d", p.PID)
			}
			return []string{fmt.Sprintf("watch port %d %s", p.Port, proc)}
		}
		return []string{fmt.Sprintf("watch port %d closed", spec.Port)}
	}
	return nil
}

func findAdapterIn(name string, adapters []discover.Adapter) (discover.Adapter, bool) {
	needle := strings.ToLower(name)
	if needle == "" {
		return discover.Adapter{}, false
	}
	for _, a := range adapters {
		an := strings.ToLower(a.Name)
		if strings.EqualFold(a.Name, name) || strings.Contains(an, needle) || strings.Contains(needle, an) {
			return a, true
		}
	}
	return discover.Adapter{}, false
}

func findPortIn(port int, ports []discover.Port) (discover.Port, bool) {
	if port <= 0 {
		return discover.Port{}, false
	}
	for _, p := range ports {
		if p.Port == port {
			return p, true
		}
	}
	return discover.Port{}, false
}

func appendUnique(items []string, item string) []string {
	for _, existing := range items {
		if existing == item {
			return items
		}
	}
	return append(items, item)
}

func compactSignals(items []string) []string {
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, item := range items {
		item = strings.TrimSpace(item)
		if item == "" || seen[item] {
			continue
		}
		seen[item] = true
		out = append(out, item)
	}
	sort.Strings(out)
	if len(out) > 3 {
		out = append(out[:3], fmt.Sprintf("+%d more", len(out)-3))
	}
	return out
}

func maxSystemClientStatus(a, b systemClientStatus) systemClientStatus {
	if b > a {
		return b
	}
	return a
}
