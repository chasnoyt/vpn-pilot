package doctor

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"singbox-watchdog/internal/admin"
	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/clientmeta"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/routediag"
	"singbox-watchdog/internal/sbgen"
	"singbox-watchdog/internal/vpnconfig"
)

// fileExists mirrors the discover-package helper so doctor doesn't depend
// on unexported names. Kept private here for the LiveSystem default.
func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// pnputilLookPathFn is the exec.LookPath seam for D10 tests.
var pnputilLookPathFn = exec.LookPath

// checkSingBox — D1/D2: sing-box binary + config.json existence and
// parseability. Missing binary is fatal (ERROR); unparseable config is WARN
// because some sing-box builds accept JSONC and the doctor shouldn't guess.
//
// D1 has three success phrasings:
//   - ERROR "required" when path is empty and no bundled binary sits in
//     ./sing-box/ — user needs to run fetch-singbox.ps1 or set an explicit path;
//   - ERROR "not found" when the configured path doesn't resolve to a file —
//     phrased differently if the path matches the bundled layout (nudge toward
//     fetch-singbox.ps1) vs. a user-supplied path (nudge toward fixing it);
//   - INFO "using bundled" when the auto-detected bundled binary was picked up.
func checkSingBox(cfg *config.Config, sys System) []Finding {
	var out []Finding
	switch {
	case cfg.SingBox.Path == "":
		out = append(out, Finding{
			Level:      LevelError,
			Field:      "singbox.path",
			Message:    "sing-box binary not found",
			Suggestion: "run scripts/fetch-singbox.ps1 to populate ./sing-box/, or set singbox.path explicitly",
		})
	case !sys.FileExists(cfg.SingBox.Path):
		bundled := config.IsBundledSingBoxPath(cfg.SingBox.Path)
		suggestion := "download sing-box from github.com/SagerNet/sing-box/releases and place it at the configured path"
		if bundled {
			suggestion = "run scripts/fetch-singbox.ps1 to populate ./sing-box/sing-box.exe"
		}
		out = append(out, Finding{
			Level:      LevelError,
			Field:      "singbox.path",
			Message:    fmt.Sprintf("sing-box binary not found at %q", cfg.SingBox.Path),
			Suggestion: suggestion,
		})
	case config.IsBundledSingBoxPath(cfg.SingBox.Path):
		out = append(out, Finding{
			Level:   LevelInfo,
			Field:   "singbox.path",
			Message: fmt.Sprintf("using bundled sing-box at %q", cfg.SingBox.Path),
		})
	}

	// Auto config RunBy: sing-box JSON is a generated runtime artifact. The user
	// does not own a singbox.config path here — effective_path is enforced
	// by config.validate(), generator output correctness is covered by
	// checkGeneratorDryRun. Nothing else to verify in this function.
	if cfg.SingBox.ConfigMode == config.SingBoxConfigModeAuto {
		return out
	}

	if cfg.SingBox.Config == "" {
		out = append(out, Finding{
			Level:      LevelError,
			Field:      "singbox.config",
			Message:    "sing-box config path is required",
			Suggestion: "set singbox.config to an existing config.json",
		})
		return out
	}
	if !sys.FileExists(cfg.SingBox.Config) {
		out = append(out, Finding{
			Level:      LevelError,
			Field:      "singbox.config",
			Message:    fmt.Sprintf("sing-box config not found at %q", cfg.SingBox.Config),
			Suggestion: "create the config file or fix the path",
		})
		return out
	}
	if _, err := sys.ParseSingBox(cfg.SingBox.Config); err != nil {
		out = append(out, Finding{
			Level:   LevelWarn,
			Field:   "singbox.config",
			Message: fmt.Sprintf("could not parse sing-box config: %v", err),
			Suggestion: "doctor can't validate bind_interface coverage until the config parses; " +
				"check for unterminated strings or trailing commas",
		})
	}
	return out
}

// checkTUN — D3/D4 legacy slot, now mode-aware.
//
// Auto mode: no-op. YAML `tun_interface` is the single source of truth; the
// generator writes it verbatim into `inbounds[type=tun].interface_name` so
// drift between YAML and JSON is impossible by construction. Physical-NIC
// heuristics moved to checkTunInterfacePhysical (J7.3).
//
// Manual mode: the TUN name is sourced from the sing-box JSON (the user's
// file). Doctor flags a physical-NIC shape here so cleanup=auto doesn't
// disable the wrong adapter, plus an INFO when the name looks TUN-like.
func checkTUN(cfg *config.Config, sys System, info discover.SingBoxInfo) []Finding {
	if cfg.SingBox.ConfigMode == config.SingBoxConfigModeAuto {
		return nil
	}
	if info.TUNInterfaceName == "" {
		return nil
	}
	name := info.TUNInterfaceName
	adapters := sys.Adapters()
	kind := lookupAdapterKind(name, adapters)
	switch kind {
	case discover.KindPhysical:
		return []Finding{{
			Level: LevelWarn,
			Field: "singbox.config.inbounds[tun].interface_name",
			Message: fmt.Sprintf(
				"TUN interface %q (from sing-box config) looks like a physical NIC — cleanup=auto would try to remove it",
				name),
			Suggestion: fmt.Sprintf(
				"rename the TUN interface in sing-box config.json to something unambiguous (e.g. %q), or set singbox.cleanup: off",
				config.DefaultTUNInterface),
		}}
	case discover.KindUnknown:
		if !looksLikeTUNName(name) {
			return []Finding{{
				Level: LevelWarn,
				Field: "singbox.config.inbounds[tun].interface_name",
				Message: fmt.Sprintf(
					"TUN interface %q (from sing-box config) doesn't match a known TUN/WinTun shape",
					name),
				Suggestion: fmt.Sprintf(
					"rename it to something TUN-shaped (e.g. %q) so cleanup can identify it unambiguously",
					config.DefaultTUNInterface),
			}}
		}
	}
	return []Finding{{
		Level:   LevelInfo,
		Field:   "singbox.config.inbounds[tun].interface_name",
		Message: fmt.Sprintf("TUN interface %q looks like a sing-box/WinTun adapter", name),
	}}
}

// checkProfileClients — D5/D6/D7: for each VPN client in the active
// profile, validate that the client adapter/port exists right now: tunnel
// adapters must be visible (and optionally operationally Up), proxy ports must
// be in range and listening, and master-owned binaries must exist.
func checkProfileClients(cfg *config.Config, sys System, profile string) []Finding {
	if profile == "" {
		return nil
	}
	members, ok := cfg.Profiles[profile]
	if !ok {
		return nil
	}
	var out []Finding
	adapters := sys.Adapters()
	for _, name := range members {
		spec, ok := cfg.Clients[name]
		if !ok {
			continue
		}
		out = append(out, checkClient(name, spec, sys, adapters, cfg.FailClosedOnClientDown())...)
	}
	return out
}

// failClosed changes what "underlay down" means for the user: with
// routing.on_client_down: block the supervisor points that client's routes at
// `block`, so traffic rejects instead of dialling a dead port/adapter. Same
// fact, different consequence — and the CTA is the same either way (bring the
// client back).
func underlayDownConsequence(failClosed bool) string {
	if failClosed {
		return "sing-box rejects traffic routed via this client until it is back (routing.on_client_down: block)"
	}
	return "sing-box routes that target into an unavailable underlay"
}

func checkClient(name string, spec config.ClientSpec, sys System, adapters []discover.Adapter, failClosed bool) []Finding {
	var out []Finding
	switch spec.Type {
	case config.TypeTunnel:
		if spec.Adapter != "" {
			adapter, visible := findAdapter(spec.Adapter, adapters)
			if !visible {
				out = append(out, Finding{
					Level:  LevelWarn,
					Field:  fmt.Sprintf("clients.%s.adapter", name),
					Client: name,
					Message: fmt.Sprintf(
						"client adapter %q is not visible right now — %s",
						spec.Adapter, underlayDownConsequence(failClosed)),
					Suggestion: suggestAdapters(adapters),
				})
			} else if spec.AdapterWatcher && !adapter.Up {
				out = append(out, Finding{
					Level:  LevelWarn,
					Field:  fmt.Sprintf("clients.%s.adapter", name),
					Client: name,
					Message: fmt.Sprintf(
						"client adapter %q is visible but not operationally up — routes through this underlay may fail",
						adapter.Name),
					Suggestion: "reconnect the native VPN client, or disable adapter_watcher if mere adapter presence is enough for this client",
				})
			}
		}
		if config.NormalizeKind(spec.Kind) == config.KindOpenVPN && !spec.AdapterWatcher {
			out = append(out, Finding{
				Level:      LevelWarn,
				Field:      fmt.Sprintf("clients.%s.adapter_watcher", name),
				Client:     name,
				Message:    "OpenVPN TAP/DCO adapters can remain visible when OpenVPN GUI/profile is disconnected; adapter presence can false-positive as Up",
				Suggestion: "set clients." + name + ".adapter_watcher: true so OpenVPN readiness requires the adapter to be operationally up",
			})
		}
		if config.NormalizeKind(spec.Kind) == config.KindOpenVPN {
			if dco, ok := visibleOpenVPNDCOAdapter(spec.Adapter, adapters); ok {
				out = append(out, Finding{
					Level:  LevelWarn,
					Field:  fmt.Sprintf("clients.%s.adapter", name),
					Client: name,
					Message: fmt.Sprintf(
						"OpenVPN DCO adapter %q is visible while config watches %q",
						dco.Name, spec.Adapter),
					Suggestion: "set clients." + name + ".adapter to the active DCO adapter, or disable OpenVPN DCO if this profile is expected to use TAP",
				})
			}
		}
	case config.TypeProxy:
		if spec.Port <= 0 || spec.Port > 65535 {
			out = append(out, Finding{
				Level:   LevelError,
				Field:   fmt.Sprintf("clients.%s.port", name),
				Client:  name,
				Message: fmt.Sprintf("port %d is out of range (1..65535)", spec.Port),
			})
		} else if holder, ok := findListeningPort(spec.Port, listeningPorts(sys)); !ok {
			out = append(out, Finding{
				Level:  LevelWarn,
				Field:  fmt.Sprintf("clients.%s.port", name),
				Client: name,
				Message: fmt.Sprintf(
					"client proxy port %d is not listening right now — %s",
					spec.Port, underlayDownConsequence(failClosed)),
				Suggestion: "start or reconnect the native proxy client, then refresh doctor; if another port is configured in the client UI, update clients." + name + ".port",
			})
		} else if expected, mismatch := portHolderMismatch(spec, holder); mismatch {
			// B27 link-attribution: "listening" alone false-negatives when a
			// foreign process grabbed the port — sing-box would hand traffic
			// to whatever squats there.
			out = append(out, Finding{
				Level:  LevelWarn,
				Field:  fmt.Sprintf("clients.%s.port", name),
				Client: name,
				Message: fmt.Sprintf(
					"client proxy port %d is held by %q (PID %d), which does not look like a %s process",
					spec.Port, holder.ProcessName, holder.PID, config.NormalizeKind(spec.Kind)),
				Suggestion: fmt.Sprintf(
					"close the conflicting program or move clients.%s.port; expected a process like %s",
					name, strings.Join(expected, " / ")),
			})
		}
	}

	if spec.RunBy == config.RunByMaster && spec.Path != "" {
		if !sys.FileExists(spec.Path) {
			out = append(out, Finding{
				Level:      LevelError,
				Field:      fmt.Sprintf("clients.%s.path", name),
				Client:     name,
				Message:    fmt.Sprintf("master-owned client binary not found at %q", spec.Path),
				Suggestion: "check the path, or pick a known binary from the wizard",
			})
		}
	}

	if spec.RunBy == config.RunByCLI && spec.CLI != "" {
		if !sys.FileExists(spec.CLI) {
			out = append(out, Finding{
				Level:   LevelError,
				Field:   fmt.Sprintf("clients.%s.cli", name),
				Client:  name,
				Message: fmt.Sprintf("run_by=cli binary not found at %q", spec.CLI),
			})
		}
	}
	return out
}

// checkBindInterfaceCoverage — D8: every tunnel client in the active
// profile should have at least one outbound.bind_interface in the sing-box
// config pointing at its adapter. Otherwise traffic won't flow through that
// VPN regardless of how healthy the adapter is.
//
// Auto config RunBy: structural invariant (generator wires bind_interface from
// ClientSpec.Adapter for every tunnel-typed client in the active profile).
// Manual config mode keeps the original drift-detection behaviour.
func checkBindInterfaceCoverage(cfg *config.Config, info discover.SingBoxInfo, profile string) []Finding {
	if cfg.SingBox.ConfigMode == config.SingBoxConfigModeAuto {
		return nil
	}
	if profile == "" || len(info.BindInterfaces) == 0 {
		return nil
	}
	members, ok := cfg.Profiles[profile]
	if !ok {
		return nil
	}
	var out []Finding
	for _, name := range members {
		spec, ok := cfg.Clients[name]
		if !ok {
			continue
		}
		if spec.Type != config.TypeTunnel || spec.Adapter == "" {
			continue
		}
		if !info.HasBindInterface(spec.Adapter) {
			out = append(out, Finding{
				Level:  LevelWarn,
				Field:  "singbox.config.outbounds",
				Client: name,
				Message: fmt.Sprintf(
					"no outbound binds to %q in sing-box config — traffic through client %q will not flow",
					spec.Adapter, name),
				Suggestion: fmt.Sprintf(
					"add bind_interface: %q to the outbound for %q in sing-box config.json",
					spec.Adapter, name),
			})
		}
	}
	return out
}

// checkSupervisorSanity — D9: wait_for_up should fit inside restart_window.
// Otherwise a client adapter/port may never get recorded as available before the
// restart window decides it tripped.
func checkSupervisorSanity(cfg *config.Config) []Finding {
	var out []Finding
	for name, spec := range cfg.Clients {
		if spec.WaitForUp > 0 && cfg.Supervisor.RestartWindow > 0 &&
			spec.WaitForUp >= cfg.Supervisor.RestartWindow {
			out = append(out, Finding{
				Level:  LevelWarn,
				Field:  fmt.Sprintf("clients.%s.wait_for_up", name),
				Client: name,
				Message: fmt.Sprintf(
					"wait_for_up (%s) ≥ supervisor.restart_window (%s); client may never recover from a freeze",
					spec.WaitForUp, cfg.Supervisor.RestartWindow),
				Suggestion: "shrink wait_for_up or grow restart_window",
			})
		}
	}
	return out
}

// checkLoggingFileAbsolute — B70: relative logging.file is brittle because
// the resulting log location depends on cwd (e.g. cwd=bin/ in production
// vs. cwd=repo root in dev). Load() absolutizes relative paths so the live
// path is stable, but the original config still expressed intent that may
// not match what the user wanted. WARN so the user fixes it explicitly.
//
// Reads Logging.RawFile (set by applyDefaults BEFORE absolutize) — NOT
// Logging.File, because the latter is always absolute after Load and the
// check would otherwise be dead code. Fall back to File when RawFile is
// empty so callers that build Config in-memory still get the check.
func checkLoggingFileAbsolute(cfg *config.Config) []Finding {
	path := strings.TrimSpace(cfg.Logging.RawFile)
	if path == "" {
		path = strings.TrimSpace(cfg.Logging.File)
	}
	if path == "" {
		return nil
	}
	if filepath.IsAbs(path) {
		return nil
	}
	return []Finding{{
		Level:      LevelWarn,
		Field:      "logging.file",
		Message:    fmt.Sprintf("logging.file is a relative path %q — may write to unexpected directory", path),
		Suggestion: "prefer absolute path",
	}}
}

// checkPnputilAvailable — D10: cleanup=auto requires pnputil.exe on PATH.
// Missing pnputil produces a WARN, not ERROR: cleanup degrades to no-op and
// sing-box still starts. cleanup=off skips the check entirely.
func checkPnputilAvailable(cfg *config.Config) []Finding {
	if cfg.SingBox.Cleanup != config.CleanupAuto {
		return nil
	}
	if _, err := pnputilLookPathFn("pnputil"); err == nil {
		return nil
	}
	return []Finding{{
		Level:      LevelWarn,
		Field:      "singbox.cleanup",
		Message:    "pnputil.exe not found on PATH; cleanup=auto cannot remove stale sing-box TUN adapters",
		Suggestion: "ensure C:\\Windows\\System32 is on PATH (default on Windows 10+), or set singbox.cleanup: off",
	}}
}

// isElevatedFn is the admin.IsElevated seam for B37 tests.
var isElevatedFn = admin.IsElevated

// checkCleanupElevation — B37: cleanup=auto mutates devices
// (Disable-NetAdapter, pnputil /remove-device) and both silently no-op
// without admin rights (-ErrorAction SilentlyContinue swallows the former;
// the latter just returns a different exit code). The user then sees
// sing-box wrestle a stale TUN with no hint why cleanup "did nothing".
// Make the policy explicit: WARN (not ERROR — sing-box usually still
// starts, Wintun only needs the adapter Disabled, not removed).
func checkCleanupElevation(cfg *config.Config) []Finding {
	if cfg.SingBox.Cleanup != config.CleanupAuto {
		return nil
	}
	elevated, err := isElevatedFn()
	if err != nil || elevated {
		// Unknown elevation state → don't guess (B16 discipline).
		return nil
	}
	return []Finding{{
		Level:      LevelWarn,
		Field:      "singbox.cleanup",
		Message:    "watchdog is not elevated; cleanup=auto cannot Disable or remove stale TUN adapters (the operations fail silently without admin rights)",
		Suggestion: "start via bin/start.ps1 (self-elevating UAC), or set singbox.cleanup: off",
	}}
}

// checkGeneratorDryRun — J7.2: auto-only. Runs sbgen.Build +
// applyOverrides against the active profile in memory; any error surfaces
// as an ERROR Finding so the user sees the exact generator failure before
// sing-box is asked to start. Mirrors the error path the orchestrator would
// hit at runtime (ConfigError state + event).
func checkGeneratorDryRun(cfg *config.Config, sys System, profile string) []Finding {
	if cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		return nil
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	if profile != "" {
		if _, ok := cfg.Profiles[profile]; !ok {
			// An unknown profile would already be caught elsewhere (validate /
			// per-client checks); generator-dry-run has nothing to add.
			return nil
		}
	}
	if profile == "" && (len(cfg.Clients) > 0 || len(cfg.Profiles) > 0) {
		// Non-bootstrap missing profile is caught by config validation.
		return nil
	}
	var vpnProfiles []vpnconfig.Profile
	if cfg.Routing.AutoBootstrap && sys.VPNProfiles != nil {
		vpnProfiles = sys.VPNProfiles()
	}
	if err := sbgen.DryRun(cfg, profile, vpnProfiles); err != nil {
		return []Finding{{
			Level:      LevelError,
			Field:      "singbox (auto)",
			Message:    fmt.Sprintf("sing-box config generator failed: %v", err),
			Suggestion: "fix the underlying YAML — routing/dns references, duplicate tags in singbox.overrides, or invalid JSON Patch path",
		}}
	}
	return nil
}

// checkRoleConflicts — J8.1/J8.2: observation-only role-conflict detection.
//
// MVP scope covers proxy clients with common built-in TUN modes
// (`kind ∈ {v2rayn, karing, hiddify, throne, happ}`). Those clients can steal the
// default route and DNS from sing-box when their own TUN is enabled — producing
// the two-routing-owners failure the auto-config contract explicitly forbids.
// Heuristic: walk sys.Adapters()
// and flag an operationally-up adapter whose name identifies it as belonging
// to this client (contains the kind substring) AND looks TUN-shaped (Kind ==
// WinTun, or name contains "tun"/"wintun"). Both conditions required to keep
// the false-positive rate low — "karing" alone could match an unrelated
// WinTun alias; "tun" alone would match sing-box's own inbound.
//
// Severity: INFO for mere visible/Up proxy-client TUN, because Windows clients
// can keep adapters around after the GUI TUN toggle changes. WARN/action lives
// in route/DNS ownership checks when that adapter actually owns traffic.
// Enforcement is never automatic; explicit Control-tab commands are one-shot
// user actions.
//
// Tunnel-client full-tunnel detection (`kind ∈ {cisco, openvpn, amneziawg}`
// routing everything vs split) is deferred — there's no reliable in-process
// way to read a specific client's routing table at the moment; the hook would
// live here once a signal exists. Logged separately to keep the scope visible.
func checkRoleConflicts(cfg *config.Config, sys System, profile string) []Finding {
	if sys.RoleConflicts == nil {
		return nil
	}
	var out []Finding
	for _, rf := range sys.RoleConflicts(cfg, profile, sys.Adapters()) {
		out = append(out, Finding{
			Level:      Level(rf.Level),
			Field:      rf.Field,
			Client:     rf.Client,
			Message:    rf.Message,
			Suggestion: rf.Suggestion,
		})
	}
	return out
}

func checkRouteOwnership(cfg *config.Config, sys System, profile string) []Finding {
	if sys.RouteSnapshot == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	snap, err := sys.RouteSnapshot(ctx, 3*time.Second)
	if err != nil {
		return []Finding{{
			Level:      LevelWarn,
			Field:      "routes",
			Message:    fmt.Sprintf("could not read route/DNS ownership snapshot: %v", err),
			Suggestion: "run from an elevated shell and refresh doctor; route ownership diagnostics are best-effort",
		}}
	}
	var out []Finding
	for _, rf := range routediag.Analyze(cfg, profile, snap) {
		out = append(out, Finding{
			Level:      Level(rf.Level),
			Field:      rf.Field,
			Client:     rf.Client,
			Message:    rf.Message,
			Suggestion: rf.Suggestion,
		})
	}
	return out
}

func checkVPNConfigDiscovery(cfg *config.Config, sys System) []Finding {
	if cfg == nil || !cfg.Probes.Enabled || !cfg.Probes.DiscoverFromVPNConfigs || sys.VPNProfiles == nil {
		return nil
	}
	profiles := sys.VPNProfiles()
	if len(profiles) == 0 {
		return []Finding{{
			Level:   LevelInfo,
			Field:   "probes.discovery",
			Message: "no OpenVPN/AnyConnect profile hints found in standard locations",
		}}
	}
	out := make([]Finding, 0, len(profiles))
	for _, p := range profiles {
		parts := []string{}
		if len(p.Domains) > 0 {
			parts = append(parts, "domains="+strings.Join(p.Domains, ","))
		}
		if len(p.Routes) > 0 {
			parts = append(parts, "routes="+strings.Join(p.Routes, ","))
		}
		if len(p.Remotes) > 0 {
			parts = append(parts, fmt.Sprintf("remotes=%d", len(p.Remotes)))
		}
		if len(parts) == 0 {
			parts = append(parts, "no routing hints")
		}
		out = append(out, Finding{
			Level:   LevelInfo,
			Field:   "probes.discovery",
			Message: fmt.Sprintf("found %s profile %q (%s)", p.Type, p.Path, strings.Join(parts, "; ")),
		})
	}
	return out
}

// checkTunInterfacePhysical — J7.3: auto-only. WARN if the declared
// singbox.tun_interface looks like a physical NIC (Ethernet / Wi-Fi /
// localised Windows name). Heuristic-only — the user can still be right
// about an exotic naming scheme; this is a shape guard, not an enforcement.
func checkTunInterfacePhysical(cfg *config.Config) []Finding {
	if cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		return nil
	}
	name := cfg.SingBox.TUNInterface
	if name == "" {
		return nil
	}
	if classifyByNameOnly(name) != discover.KindPhysical {
		return nil
	}
	return []Finding{{
		Level: LevelWarn,
		Field: "singbox.tun_interface",
		Message: fmt.Sprintf(
			"tun_interface %q looks like a physical NIC — cleanup=auto would try to remove it before each sing-box start",
			name),
		Suggestion: fmt.Sprintf(
			"rename singbox.tun_interface to something unambiguous (e.g. %q); cleanup targets this exact name",
			config.DefaultTUNInterface),
	}}
}

// ---- small helpers ----

func lookupAdapterKind(name string, adapters []discover.Adapter) discover.AdapterKind {
	needle := strings.ToLower(name)
	for _, a := range adapters {
		if strings.EqualFold(a.Name, name) || strings.Contains(strings.ToLower(a.Name), needle) {
			return a.Kind
		}
	}
	// Name doesn't match any adapter present. Classify by name alone so the
	// "doesn't look like TUN" heuristic still fires for obvious cases.
	return classifyByNameOnly(name)
}

func classifyByNameOnly(name string) discover.AdapterKind {
	// Lean on the discover package's classifier with an empty description.
	// That path falls through to name-based heuristics only.
	n := strings.ToLower(name)
	switch {
	case strings.HasPrefix(n, "tun-"), strings.HasPrefix(n, "wg-"), strings.HasPrefix(n, "tap-"),
		strings.HasSuffix(n, "-tun"):
		return discover.KindWinTun
	case strings.Contains(n, "wintun"), strings.Contains(n, "wireguard"):
		return discover.KindWinTun
	case strings.Contains(n, "openvpn"):
		return discover.KindOpenVPN
	case strings.Contains(n, "anyconnect"), strings.Contains(n, "cisco"):
		return discover.KindAnyConnect
	}
	physicalSubstrings := []string{
		"ethernet", "wi-fi", "wifi", "wireless", "bluetooth",
		"подключение по локальной сети", "беспроводная сеть",
	}
	for _, s := range physicalSubstrings {
		if strings.Contains(n, s) {
			return discover.KindPhysical
		}
	}
	return discover.KindUnknown
}

func looksLikeTUNName(name string) bool {
	kind := classifyByNameOnly(name)
	return kind != discover.KindUnknown && kind != discover.KindPhysical
}

func findAdapter(name string, adapters []discover.Adapter) (discover.Adapter, bool) {
	needle := strings.ToLower(name)
	for _, a := range adapters {
		if strings.EqualFold(a.Name, name) || strings.Contains(strings.ToLower(a.Name), needle) {
			return a, true
		}
	}
	return discover.Adapter{}, false
}

func visibleOpenVPNDCOAdapter(configured string, adapters []discover.Adapter) (discover.Adapter, bool) {
	configured = strings.TrimSpace(configured)
	for _, a := range adapters {
		if configured != "" && strings.EqualFold(a.Name, configured) {
			continue
		}
		haystack := strings.ToLower(a.Name + " " + a.Description)
		if a.Kind == discover.KindOpenVPN && (strings.Contains(haystack, "dco") || strings.Contains(haystack, "data channel offload")) {
			return a, true
		}
	}
	return discover.Adapter{}, false
}

func adapterVisible(name string, adapters []discover.Adapter) bool {
	_, ok := findAdapter(name, adapters)
	return ok
}

func portListening(port int, ports []discover.Port) bool {
	_, ok := findListeningPort(port, ports)
	return ok
}

// findListeningPort returns the listener entry for port, when present.
func findListeningPort(port int, ports []discover.Port) (discover.Port, bool) {
	for _, p := range ports {
		if p.Port == port {
			return p, true
		}
	}
	return discover.Port{}, false
}

// portHolderMismatch reports whether the process listening on a proxy
// client's port is clearly NOT that client (B27 link-attribution). Soft by
// design: an unresolved holder name (access denied, process gone) or a kind
// without a known process identity returns mismatch=false — we only warn
// when we positively recognise a foreign holder. expected carries the
// canonical executable names for the suggestion text.
func portHolderMismatch(spec config.ClientSpec, holder discover.Port) (expected []string, mismatch bool) {
	holderName := strings.ToLower(strings.TrimSpace(holder.ProcessName))
	if holderName == "" {
		return nil, false
	}
	expected = clientmeta.ProcessNamesForBypass(spec)
	if len(expected) == 0 {
		return nil, false // generic/unknown kind — nothing to compare against
	}
	holderBase := strings.TrimSuffix(holderName, ".exe")
	for _, exe := range expected {
		want := strings.ToLower(strings.TrimSuffix(exe, ".exe"))
		if holderBase == want || strings.Contains(holderBase, want) || strings.Contains(want, holderBase) {
			return expected, false
		}
	}
	for _, needle := range clientmeta.ProcessNeedles(spec) {
		if needle != "" && strings.Contains(holderBase, strings.ToLower(needle)) {
			return expected, false
		}
	}
	return expected, true
}

func listeningPorts(sys System) []discover.Port {
	if sys.ListeningPorts == nil {
		return nil
	}
	return sys.ListeningPorts()
}

// suggestAdapters builds a compact suggestion string listing non-physical
// adapters currently visible, so users staring at "adapter not visible" get
// an immediate hint of what to try instead.
func suggestAdapters(adapters []discover.Adapter) string {
	var names []string
	for _, a := range adapters {
		if a.Kind == discover.KindPhysical || a.Kind == discover.KindLoopback {
			continue
		}
		names = append(names, a.Name)
	}
	if len(names) == 0 {
		return "no VPN-shaped adapters visible right now; verify the client is installed"
	}
	return "visible VPN-shaped adapters: " + strings.Join(names, ", ")
}

// scheduledTaskExistsFn is the seam for I.1 tests. The default impl shells
// out to schtasks.exe — Windows-only — and returns false on non-Windows
// (LookPath fails, exec returns error). Tests stub this.
var scheduledTaskExistsFn = func(name string) bool {
	if _, err := exec.LookPath("schtasks"); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "schtasks", "/Query", "/TN", name)
	return boundedexec.Run(ctx, cmd) == nil
}

// karingTunGuardTaskName is the canonical scheduled-task name registered by
// bin/scripts/install-karing-guard.ps1. Single source of truth so doctor
// and installer cannot drift.
const karingTunGuardTaskName = "Karing TUN Guard"

// checkKaringTunGuard — I.1 from PLAN.KARING-TUN-GUARD.md. Diagnostic-only:
// if the active profile contains any client with a proxy-self-tun kind
// (karing/v2rayn/hiddify/throne/happ) and the "Karing TUN Guard" Windows
// scheduled task is NOT registered, emit a LevelWarn nudging the user to
// install the sidecar. Never modifies anything; never errors out.
//
// The check is deliberately profile-aware: a karing client in some other
// (inactive) profile is not a current risk and emits nothing. The check is
// also kind-only, not adapter-detection: a Karing TUN may be currently
// invisible (Karing closed) yet pop up the moment the user starts Karing,
// so the warning fires whenever a qualifying client is in the live profile.
func checkKaringTunGuard(cfg *config.Config, profile string) []Finding {
	if cfg == nil {
		return nil
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	if profile == "" {
		return nil
	}
	clientNames, ok := cfg.Profiles[profile]
	if !ok {
		return nil
	}

	var qualifying []string
	for _, name := range clientNames {
		spec, ok := cfg.Clients[name]
		if !ok {
			continue
		}
		if config.IsProxySelfTunKind(spec.Kind) {
			qualifying = append(qualifying, name)
		}
	}
	if len(qualifying) == 0 {
		return nil
	}

	if scheduledTaskExistsFn(karingTunGuardTaskName) {
		return nil
	}

	return []Finding{{
		Level: LevelWarn,
		Field: "supervisor.karing_tun_guard",
		Message: fmt.Sprintf(
			"active profile %q contains proxy-self-tun client(s) %s but the %q scheduled task is not registered",
			profile, strings.Join(qualifying, ", "), karingTunGuardTaskName,
		),
		Suggestion: "from elevated PowerShell: .\\bin\\scripts\\install-karing-guard.ps1, then launch via .\\bin\\start.ps1 instead of watchdog.exe",
	}}
}
