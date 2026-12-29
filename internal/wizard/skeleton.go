package wizard

import (
	"sort"
	"strings"

	"singbox-watchdog/internal/clientmeta"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
)

// skeletonResult holds the output of buildSkeleton: discovered paths and the
// pre-populated client list. Apply() transfers it into a *config.Config.
type skeletonResult struct {
	SingBoxPath string
	Clients     []skeletonClient
}

// skeletonClient is one pre-populated VPN client derived from discovery.
type skeletonClient struct {
	PresetID string
	Name     string // client map key
	Adapter  string // tunnel clients
	Port     int    // proxy clients
	Path     string // run_by=master clients
	Active   bool   // adapter is up or proxy port is listening
}

// AutoInitSummary describes the valid clients discovered for automatic
// bootstrap. Skipped contains known clients that were detected but could not
// produce a structurally valid ClientSpec without user input.
type AutoInitSummary struct {
	SingBoxPath string
	Clients     []string
	Skipped     []string
	// Duplicates lists discovered clients NOT added because an existing
	// client already claims the same adapter (B22: auto-"anyconnect" must
	// not duplicate a hand-written "ac-corp" on the same alias).
	Duplicates []string
}

// AutoDiscoverValid runs live discovery and applies only structurally valid
// clients to cfg. It is used by the non-interactive first-start bootstrap; the
// wizard keeps using skeletonResult.Apply so it can show incomplete entries
// for the user to finish manually.
func AutoDiscoverValid(cfg *config.Config) AutoInitSummary {
	sr := buildSkeleton(LiveSystem())
	return sr.ApplyAutoSelected(cfg)
}

// AutoDiscoverSelected applies only the client names selected by the
// first-start confirmation UI. Unknown names are ignored; discovered but
// unselected clients are reported as skipped for log visibility.
func AutoDiscoverSelected(cfg *config.Config, selected []string) AutoInitSummary {
	sr := buildSkeleton(LiveSystem())
	return sr.ApplySelected(cfg, selected)
}

// AutoAppendValid runs live discovery and appends newly discovered valid
// clients to the active/default profile without replacing existing profiles.
func AutoAppendValid(cfg *config.Config) AutoInitSummary {
	return AutoAppendValidWithSystem(cfg, LiveSystem())
}

// AutoAppendValidWithSystem is AutoAppendValid with caller-supplied discovery.
// The TUI uses this to consume a background discovery snapshot without
// re-running live PowerShell / registry probes on the UI update path.
func AutoAppendValidWithSystem(cfg *config.Config, sys System) AutoInitSummary {
	sr := buildSkeleton(sys)
	return sr.AppendValid(cfg)
}

// buildSkeleton runs discovery via sys and maps results to preset-based
// skeletonClients. One client per preset type (first match wins). Pure:
// caller substitutes a stub System in tests.
func buildSkeleton(sys System) skeletonResult {
	var result skeletonResult

	var binaries map[string]discover.Binary
	if sys.FindBinaries != nil {
		binaries = sys.FindBinaries()
	}
	if b, ok := binaries[discover.BinSingBox]; ok && b.Path != "" {
		result.SingBoxPath = b.Path
	}

	var adapters []discover.Adapter
	if sys.Adapters != nil {
		adapters = sys.Adapters()
	}
	var ports []discover.Port
	if sys.ListeningPorts != nil {
		ports = sys.ListeningPorts()
	}

	added := make(map[string]bool)

	// Adapter-based presets (run_by=user tunnel clients).
	for _, a := range adapters {
		switch {
		case a.Kind == discover.KindAnyConnect && !added["anyconnect"]:
			result.Clients = append(result.Clients, skeletonClient{
				PresetID: "anyconnect",
				Name:     "anyconnect",
				Adapter:  a.Name,
				Active:   adapterIsUp(a),
			})
			added["anyconnect"] = true

		case (a.Kind == discover.KindTAP || a.Kind == discover.KindOpenVPN) && !added["openvpn-gui"]:
			result.Clients = append(result.Clients, skeletonClient{
				PresetID: "openvpn-gui",
				Name:     "openvpn",
				Adapter:  a.Name,
				Active:   adapterIsUp(a),
			})
			added["openvpn-gui"] = true
		case adapterLooksLikeAmneziaWG(a) && !added["amneziawg"]:
			result.Clients = append(result.Clients, skeletonClient{
				PresetID: "amneziawg",
				Name:     "amneziawg",
				Adapter:  a.Name,
				Active:   adapterIsUp(a),
			})
			added["amneziawg"] = true
		}
	}

	// Binary-based fallback for run_by=user clients with no active adapter.
	// Works when the VPN client is installed but not currently connected.
	if !added["anyconnect"] {
		if b, ok := binaries[discover.BinAnyConnect]; ok && b.Path != "" {
			result.Clients = append(result.Clients, skeletonClient{
				PresetID: "anyconnect",
				Name:     "anyconnect",
				// Adapter left empty — filled automatically if VPN connects before [r],
				// otherwise the user sets it in the wizard's client editor.
			})
			added["anyconnect"] = true
		}
	}

	// Binary-based proxy presets are attach/user clients by default. We may not
	// be able to prove the GUI process is currently running, but auto-init must
	// never take ownership of a native GUI by launching or restarting it.
	for i := range Presets {
		p := &Presets[i]
		if p.Template.Type != config.TypeProxy || p.Template.RunBy != config.RunByUser || p.BinaryKey == "" || added[p.ID] {
			continue
		}
		b, ok := binaries[p.BinaryKey]
		if !ok || b.Path == "" {
			continue
		}
		port := p.DefaultPort
		active := false
		if detectedPort, ok := matchingPortForPreset(p, ports); ok {
			port = detectedPort
			active = true
		}
		result.Clients = append(result.Clients, skeletonClient{
			PresetID: p.ID,
			Name:     p.DefaultName,
			Port:     port,
			Active:   active,
		})
		added[p.ID] = true
	}

	return result
}

// Apply transfers the skeleton into cfg: fills SingBox.Path if discovered,
// upserts clients into cfg.Clients, and creates a "default" profile with all
// discovered client names. No-op when there are no discovered clients.
func (sr skeletonResult) Apply(cfg *config.Config) {
	if sr.SingBoxPath != "" {
		cfg.SingBox.Path = sr.SingBoxPath
	}
	if len(sr.Clients) == 0 {
		return
	}
	if cfg.Clients == nil {
		cfg.Clients = make(map[string]config.ClientSpec)
	}

	var profileMembers []string
	for _, sc := range sr.Clients {
		p := Find(sc.PresetID)
		if p == nil {
			continue
		}
		spec := p.localizedTemplate()
		spec.Adapter = sc.Adapter
		if sc.Port > 0 {
			spec.Port = sc.Port
		} else if p.DefaultPort > 0 {
			spec.Port = p.DefaultPort
		}
		if sc.Path != "" && spec.RunBy == config.RunByMaster {
			spec.Path = sc.Path
		}
		name := sc.Name
		if name == "" {
			name = p.DefaultName
		}
		cfg.Clients[name] = spec
		profileMembers = append(profileMembers, name)
	}

	if len(profileMembers) > 0 {
		if cfg.Profiles == nil {
			cfg.Profiles = make(map[string][]string)
		}
		cfg.Profiles["default"] = profileMembers
		cfg.DefaultProfile = "default"
	}
}

func (sr skeletonResult) ApplyAutoSelected(cfg *config.Config) AutoInitSummary {
	selected := make([]string, 0, len(sr.Clients))
	for _, sc := range sr.Clients {
		if sc.Active {
			selected = append(selected, sc.Name)
		}
	}
	return sr.ApplySelected(cfg, selected)
}

func (sr skeletonResult) ApplyValid(cfg *config.Config) AutoInitSummary {
	return sr.ApplySelected(cfg, nil)
}

func (sr skeletonResult) ApplySelected(cfg *config.Config, selected []string) AutoInitSummary {
	var summary AutoInitSummary
	if sr.SingBoxPath != "" {
		cfg.SingBox.Path = sr.SingBoxPath
		summary.SingBoxPath = sr.SingBoxPath
	}
	if len(sr.Clients) == 0 {
		return summary
	}
	if cfg.Clients == nil {
		cfg.Clients = make(map[string]config.ClientSpec)
	}

	var profileMembers []string
	selectedSet := map[string]bool{}
	filterSelected := selected != nil
	for _, name := range selected {
		selectedSet[name] = true
	}
	for _, sc := range sr.Clients {
		name, spec, ok := specFromSkeleton(sc)
		if !ok {
			continue
		}
		if filterSelected && !selectedSet[name] {
			summary.Skipped = append(summary.Skipped, name)
			continue
		}
		if !autoSpecValid(spec) {
			summary.Skipped = append(summary.Skipped, name)
			continue
		}
		cfg.Clients[name] = spec
		profileMembers = append(profileMembers, name)
		summary.Clients = append(summary.Clients, name)
	}

	if len(profileMembers) > 0 {
		if cfg.Profiles == nil {
			cfg.Profiles = make(map[string][]string)
		}
		cfg.Profiles["default"] = profileMembers
		cfg.DefaultProfile = "default"
	}
	return summary
}

func (sr skeletonResult) AppendValid(cfg *config.Config) AutoInitSummary {
	var summary AutoInitSummary
	if sr.SingBoxPath != "" && cfg.SingBox.Path == "" {
		cfg.SingBox.Path = sr.SingBoxPath
		summary.SingBoxPath = sr.SingBoxPath
	}
	if len(sr.Clients) == 0 {
		return summary
	}
	if cfg.Clients == nil {
		cfg.Clients = make(map[string]config.ClientSpec)
	}
	if cfg.Profiles == nil {
		cfg.Profiles = make(map[string][]string)
	}
	profile := cfg.DefaultProfile
	if profile == "" {
		profile = "default"
		cfg.DefaultProfile = profile
	}
	members := cfg.Profiles[profile]
	previousDefault := ""
	if cfg.Routing.Default == "" {
		previousDefault = implicitDefaultRouteRef(cfg, members)
	}
	memberSet := make(map[string]bool, len(members))
	for _, m := range members {
		memberSet[m] = true
	}

	for _, sc := range sr.Clients {
		name, spec, ok := specFromSkeleton(sc)
		if !ok {
			continue
		}
		if !sc.Active {
			summary.Skipped = append(summary.Skipped, name)
			continue
		}
		if _, exists := cfg.Clients[name]; exists {
			continue
		}
		if !autoSpecValid(spec) {
			summary.Skipped = append(summary.Skipped, name)
			continue
		}
		if owner := adapterOwner(cfg, spec.Adapter); owner != "" {
			// B22: the adapter already belongs to a configured client —
			// adding a second one would double every per-client signal
			// (doctor, dnscleanup, SIGNAL rows) for the same underlay.
			summary.Duplicates = append(summary.Duplicates, name+" (adapter held by "+owner+")")
			continue
		}
		cfg.Clients[name] = spec
		if !memberSet[name] {
			members = append(members, name)
			memberSet[name] = true
		}
		summary.Clients = append(summary.Clients, name)
	}
	if len(summary.Clients) > 0 {
		cfg.Profiles[profile] = members
		if cfg.Routing.Default == "" && previousDefault != "" {
			cfg.Routing.Default = previousDefault
		}
	}
	return summary
}

// adapterOwner returns the name of the existing client whose adapter matches
// alias (case-insensitive), or "". Names are scanned in sorted order for
// deterministic attribution when two clients share an adapter.
func adapterOwner(cfg *config.Config, alias string) string {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return ""
	}
	names := make([]string, 0, len(cfg.Clients))
	for n := range cfg.Clients {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if strings.EqualFold(strings.TrimSpace(cfg.Clients[n].Adapter), alias) {
			return n
		}
	}
	return ""
}

func implicitDefaultRouteRef(cfg *config.Config, members []string) string {
	for _, name := range members {
		if cfg.Clients[name].Type == config.TypeTunnel {
			return "via:" + name
		}
	}
	for _, name := range members {
		if cfg.Clients[name].Type == config.TypeProxy {
			return "via:" + name
		}
	}
	return ""
}

func specFromSkeleton(sc skeletonClient) (string, config.ClientSpec, bool) {
	p := Find(sc.PresetID)
	if p == nil {
		return "", config.ClientSpec{}, false
	}
	spec := p.localizedTemplate()
	spec.Adapter = sc.Adapter
	if sc.Port > 0 {
		spec.Port = sc.Port
	} else if p.DefaultPort > 0 {
		spec.Port = p.DefaultPort
	}
	if sc.Path != "" && spec.RunBy == config.RunByMaster {
		spec.Path = sc.Path
	}
	name := sc.Name
	if name == "" {
		name = p.DefaultName
	}
	return name, spec, true
}

func adapterLooksLikeAmneziaWG(a discover.Adapter) bool {
	text := strings.ToLower(a.Name + " " + a.Description)
	return strings.Contains(text, "amnezia") ||
		strings.Contains(text, "wireguard") ||
		strings.Contains(text, "amneziawg")
}

func adapterIsUp(a discover.Adapter) bool {
	return a.Up || strings.EqualFold(a.Status, "up")
}

func matchingPortForPreset(p *Preset, ports []discover.Port) (int, bool) {
	if p == nil || p.Template.Type != config.TypeProxy {
		return 0, false
	}
	defaultPort := p.DefaultPort
	kind := config.NormalizeKind(p.Template.Kind)
	processNeedle := strings.ToLower(kind)
	for _, port := range ports {
		process := strings.ToLower(port.ProcessName)
		// DefaultPort attribution loses to a process name that already names a
		// different proxy client — v2rayN and Happ both default to 10808.
		if defaultPort > 0 && port.Port == defaultPort &&
			!clientmeta.ProcessIdentifiesOtherProxyKind(port.ProcessName, kind) {
			return port.Port, true
		}
		if processNeedle != "" && processNeedle != config.KindGeneric && strings.Contains(process, processNeedle) {
			return port.Port, true
		}
	}
	return 0, false
}

func autoSpecValid(spec config.ClientSpec) bool {
	switch spec.Type {
	case config.TypeTunnel:
		if spec.Adapter == "" {
			return false
		}
	case config.TypeProxy:
		if spec.Port <= 0 {
			return false
		}
	default:
		return false
	}
	switch spec.RunBy {
	case config.RunByMaster:
		return spec.Path != ""
	case config.RunByUser:
		return true
	case config.RunByCLI:
		return spec.CLI != "" && len(spec.ConnectArgs) > 0
	default:
		return false
	}
}
