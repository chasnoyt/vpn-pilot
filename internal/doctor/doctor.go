// Package doctor validates a loaded config against the live Windows system.
// It consumes the primitives exposed by internal/discover to decide whether
// declared adapters exist, ports look sensible, binaries are present, pnputil
// is available for cleanup=auto, and singbox.tun_adapters isn't accidentally
// pointing at physical NICs.
//
// Doctor.Run is called in three places:
//  1. pre-flight, from cmd/watchdog (run subcommand) — WARN → logs, ERROR → abort;
//  2. on demand from the TUI ([d] hotkey) and automatically after
//     CmdSwitchProfile — surfaces a refreshed findings slice via
//     EventConfigChecked.
//
// One check additionally runs on its own runtime cadence: TUNPlaneCheck (the
// TUN TCP-plane probe) is re-run by the orchestrator's watcher after every
// sing-box (re)start and periodically, because at pre-flight the TUN is down
// and the check is silent by contract (B133.detect trigger surface).
package doctor

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/egress"
	"singbox-watchdog/internal/leakwatch"
	"singbox-watchdog/internal/routediag"
	"singbox-watchdog/internal/tunprobe"
	"singbox-watchdog/internal/vpnconfig"
	"singbox-watchdog/internal/winnet"
)

// System is the slice of discover functions Run needs. Abstracting it lets
// tests pass in a synthetic system without poking real adapters/ports.
type System struct {
	Adapters       func() []discover.Adapter
	ListeningPorts func() []discover.Port
	ParseSingBox   func(path string) (discover.SingBoxInfo, error)
	FileExists     func(path string) bool
	RouteSnapshot  func(context.Context, time.Duration) (routediag.Snapshot, error)
	RoleConflicts  func(*config.Config, string, []discover.Adapter) []routediag.Finding
	VPNProfiles    func() []vpnconfig.Profile
	// WSLNet resolves the live WSL2 network facts (host gateway IP, subnet CIDR,
	// prefix) when a WSL2 vEthernet is present; ok=false otherwise. Lets
	// checkWSLEgress name the exact subnet + firewall command. nil in tests that
	// do not exercise it (checkWSLEgress then falls back to the generic finding).
	WSLNet func() (gateway, subnet string, prefix int, ok bool)
	// DirectProbe runs one direct (unmanaged-path) canary probe for
	// checkDirectEgress. nil skips the check (tests that don't exercise it).
	DirectProbe func(ctx context.Context, host string, timeout time.Duration) egress.DirectResult
	// TUNPlane probes the pilot's own TUN (UDP and TCP to its peer address) for
	// checkTUNTCPPlane. nil skips the check (tests that don't exercise it).
	TUNPlane func(ctx context.Context, peer string, timeout time.Duration) tunprobe.Result
	// SplitDNSLookup resolves a fully qualified name via the system resolver
	// (endpoint empty) or an explicit DNS endpoint. nil skips the check.
	SplitDNSLookup func(ctx context.Context, host, endpoint string) ([]netip.Addr, error)
	// NetworkCategory resolves the Windows Firewall profile (NLA category) the
	// named adapter's network currently sits in; ok=false when it cannot be
	// known (adapter absent or down, registry not readable, non-Windows). nil
	// skips the attribution that uses it.
	NetworkCategory func(alias string) (winnet.NetworkCategory, bool)
	// FirewallProfiles returns each Windows Firewall profile's inbound policy;
	// nil when not readable. Together with NetworkCategory it lets
	// checkTUNTCPPlane name the B133 root cause — a profile in "block all
	// inbound" mode swallowing the system stack's redirected SYNs — instead of
	// only reporting the dead plane.
	FirewallProfiles func() map[winnet.NetworkCategory]winnet.FirewallProfile
	// WinINETProxy returns the per-user WinINET proxy (Enable / Server /
	// Override) for checkSystemProxyBypass; ok=false when unreadable. nil
	// skips the check.
	WinINETProxy func() (discover.WinINETProxy, bool)
	// LeakReport samples loopback traffic to underlay proxy ports and the
	// ownership of the pilot's own inbound ports for checkLoopbackLeak;
	// ok=false when the TCP table could not be read. nil skips the check.
	LeakReport func(cfg *config.Config, doors []leakwatch.Door, seats []leakwatch.Seat) (leakwatch.Report, bool)
}

// LiveSystem wires System to the real discover package. cmd/watchdog uses
// this; tests build their own System literal.
func LiveSystem() System {
	return System{
		Adapters:         discover.Adapters,
		ListeningPorts:   discover.ListeningPorts,
		ParseSingBox:     discover.ParseSingBoxConfig,
		FileExists:       fileExists,
		RouteSnapshot:    routediag.LiveSnapshot,
		RoleConflicts:    routediag.AnalyzeRoleConflicts,
		VPNProfiles:      vpnconfig.Discover,
		WSLNet:           liveWSLNet,
		DirectProbe:      liveDirectProbe,
		TUNPlane:         liveTUNPlaneProbe,
		SplitDNSLookup:   liveSplitDNSLookup,
		NetworkCategory:  liveNetworkCategory,
		FirewallProfiles: liveFirewallProfiles,
		WinINETProxy:     liveWinINETProxy,
		LeakReport:       leakwatch.LiveReport,
	}
}

// Run applies every check and returns findings in a stable order: sing-box
// first, then tun_adapters, then bind_interface coverage, then each client
// in profile iteration order, then cross-cutting sanity checks such as
// supervisor timing and cleanup tool availability.
//
// profile names which profile to validate against. Empty string selects
// cfg.DefaultProfile; a nonexistent profile falls back to DefaultProfile
// silently (the caller is responsible for passing a valid name).
func Run(cfg *config.Config, sys System, profile string) []Finding {
	if cfg == nil {
		return nil
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	if _, ok := cfg.Profiles[profile]; !ok {
		profile = cfg.DefaultProfile
	}

	// One read-only snapshot per Run, shared by all checks (including probes).
	// A subsequent doctor run observes fresh OS state; nothing is cached across
	// runs. sync.OnceValue also prevents duplicate reads from parallel probes.
	if sys.Adapters != nil {
		sys.Adapters = sync.OnceValue(sys.Adapters)
	}
	if sys.ListeningPorts != nil {
		sys.ListeningPorts = sync.OnceValue(sys.ListeningPorts)
	}
	if sys.VPNProfiles != nil {
		sys.VPNProfiles = sync.OnceValue(sys.VPNProfiles)
	}

	// Network waits overlap local checks, without parallelizing CPU-heavy
	// discovery. Join both before returning and preserve finding order.
	var directFindings, tunFindings, splitDNSFindings []Finding
	var probes sync.WaitGroup
	probes.Go(func() { directFindings = checkDirectEgress(cfg, sys, profile) })
	probes.Go(func() { tunFindings = checkTUNTCPPlane(cfg, sys) })
	probes.Go(func() { splitDNSFindings = checkSplitDNS(cfg, sys) })

	var out []Finding
	out = append(out, checkSingBox(cfg, sys)...)

	// Only manual config mode has a user-owned sing-box JSON to parse. In auto
	// mode, cfg.SingBox.Config is empty and the JSON is a generated artifact
	// we don't read back here (checkGeneratorDryRun covers its correctness).
	var sbInfo discover.SingBoxInfo
	if cfg.SingBox.ConfigMode == config.SingBoxConfigModeManual {
		sbInfo, _ = sys.ParseSingBox(cfg.SingBox.Config)
	}

	out = append(out, checkTUN(cfg, sys, sbInfo)...)
	out = append(out, checkTunInterfacePhysical(cfg)...)
	out = append(out, checkProfileClients(cfg, sys, profile)...)
	out = append(out, checkPreRoutingReadiness(cfg, sys, profile)...)
	out = append(out, checkRoleConflicts(cfg, sys, profile)...)
	out = append(out, checkRoutingPolicy(cfg, profile)...)
	out = append(out, checkRouteOwnership(cfg, sys, profile)...)
	out = append(out, checkVPNConfigDiscovery(cfg, sys)...)
	out = append(out, checkBindInterfaceCoverage(cfg, sbInfo, profile)...)
	out = append(out, checkGeneratorDryRun(cfg, sys, profile)...)
	out = append(out, checkSupervisorSanity(cfg)...)
	out = append(out, checkLoggingFileAbsolute(cfg)...)
	out = append(out, checkPnputilAvailable(cfg)...)
	out = append(out, checkCleanupElevation(cfg)...)
	out = append(out, checkKaringTunGuard(cfg, profile)...)
	out = append(out, checkBrowserDoH(cfg, sys)...)
	out = append(out, checkSystemProxyBypass(cfg, sys)...)
	out = append(out, checkLoopbackLeak(cfg, sys)...)
	out = append(out, checkWSLEgress(cfg, sys)...)
	probes.Wait()
	out = append(out, directFindings...)
	out = append(out, tunFindings...)
	out = append(out, splitDNSFindings...)
	return out
}
