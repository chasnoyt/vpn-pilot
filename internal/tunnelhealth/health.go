// Package tunnelhealth detects "zombie" VPN underlay adapters — those
// in Status:Up state where the OS thinks the tunnel is alive but no
// actual traffic flows through it (ICMP may pass, TCP does not, DNS
// pushes don't reach the upstream server).
//
// Observed scenario (2026-05-27): after watchdog killed and restarted
// multiple times around an OpenVPN session, the TAP-Windows6 adapter
// stayed Up with push'd routes still in place, but TCP to internal
// 192.0.2.53:53 timed out. The OpenVPN handshake had silently
// half-broken. The OpenVPN process and service were healthy, the
// adapter looked healthy, but traffic was dead.
//
// Architecture: alert-only event-driven watcher. Start() runs an
// immediate startup probe across every supplied tunnel client, then
// keeps one goroutine per client that reacts to subsequent LinkUp /
// LinkDown transitions on the adapter. On LinkUp (after a 15s grace
// for the VPN client to finish its L4 handshake) the watcher
// re-probes; if the probe reports the tunnel zombie, it emits a
// RuntimeAlert with a per-kind manual-action suggestion. The package
// NEVER modifies adapter or service state — that authority is reserved
// to the user, because a 2026-05-27 incident proved that automated
// Disable+Enable cycles on top of a false-positive probe broke real
// working tunnels (B16).
//
// Detection: see anyDNSReachable in this file (private-RFC-1918 DNS
// targets + UDP DNS-query probe, B16 fix). The probe must be UDP
// because internal-DNS servers nearly always close TCP:53.
//
// Watcher: see internal/tunnelhealth/watcher.go.
// Alert emission: see internal/tunnelhealth/recovery.go.
//
// Windows-only. Mirrors structure of internal/dnscleanup and
// internal/wintunguard for consistency.
package tunnelhealth

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/admin"
	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/dnsprobe"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/psquote"
	"singbox-watchdog/internal/sysexe"
	"singbox-watchdog/internal/winnet"
)

// LogFn mirrors the same shape as other in-process guard packages.
type LogFn func(level, msg string)

const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

const logPrefix = "tunnel-health"

// probeTimeout bounds the wait for a UDP DNS reply. A working internal
// DNS server typically replies within ~100ms over a LAN-grade VPN
// tunnel; 2s gives generous headroom while keeping a truly zombie
// tunnel from blocking the watcher indefinitely. Total Check latency
// is bounded by probeTimeout * len(privateDNS).
const probeTimeout = 2 * time.Second

// Guard owns per-client recovery state and the production seams for
// PowerShell shell-out + admin check. Tests substitute runPSFn /
// elevatedFn / nowFn / sleepFn to drive the state machine
// deterministically (in particular: replace the multi-second waits
// inside recoverAdapter, restartService and the postStepWait between
// recovery steps with an immediate return).
type Guard struct {
	log        LogFn
	runPSFn    func(ctx context.Context, command string) (string, error)
	elevatedFn func() (bool, error)
	nowFn      func() time.Time
	// probeFn is the DNS reachability probe. Production binds to nativeProbe:
	// a UDP:53 query pinned to the adapter under test (B112). Tests substitute
	// a closure that answers per-IP without touching the network.
	probeFn func(ctx context.Context, ip string, ifIndex int) bool
	// sleepFn is the cancellable sleep used by every internal wait
	// (recoverAdapter's settle, restartService's settle, runRecovery's
	// postStepWait). Returns ctx.Err() if ctx is cancelled before d
	// elapses, nil otherwise. Tests substitute a no-op closure.
	sleepFn func(ctx context.Context, d time.Duration) error

	// offlineFn reports a missing internet uplink (internal/uplink). While it
	// is true a probe is skipped before its two PowerShell queries: a tunnel
	// cannot reach its DNS without an uplink, so "zombie — reconnect manually"
	// would be wrong advice, and an outage makes the tunnel adapters flap
	// (2026-10-02: AnyConnect re-established every ~20 s, each LinkUp queued a
	// probe). nil = always online. Set before Start.
	offlineFn func() bool

	// nativeReads answers queryAdapter / queryDNS without PowerShell (B159).
	// New sets it; tests clear it so their runPSFn stub sees the reads.
	nativeReads bool

	// hijackOnce rate-limits the "probe channel is compromised" WARN to one
	// per session. See probeChannelHijacked.
	hijackOnce sync.Once

	// Data plane (dataplane.go). gwFn / tcpFn are the gateway-ARP and pinned
	// TCP signals (production: nativeGateway / nativeTCP; nil = signal not
	// available). dataSink publishes the per-client verdict to the TUI;
	// recoverFn asks the client's activator for a reconnect; recoverMode
	// gates it. checkInterval is the background re-check while Up (<=0 =
	// triggers only).
	gwFn          func(ctx context.Context, ifIndex int) signal
	tcpFn         func(ctx context.Context, hostport string, ifIndex int) signal
	dataSink      func(events.TunnelDataStat)
	recoverFn     func(client, reason string)
	recoverMode   string
	checkInterval time.Duration

	trigMu   sync.Mutex
	byName   map[string]string        // client name (and alias) → adapter
	triggers map[string]chan struct{} // adapter → in-band trigger
	targets  map[string]targetNote    // adapter → last failed destination

	recMu      sync.Mutex
	recoveries map[string]*recoveryState
}

// Recovery modes (config supervisor.tunnel_recovery).
const (
	recoverReconnect = "reconnect"
	recoverAlert     = "alert"
)

// recoveryState is the per-client memory of the guard: the alert-emission
// rate-limit (lastVerdictZombie / lastAt — reset when the adapter goes down),
// the data-plane verdict shown to the user, and the automatic-reconnect
// budget. The budget (attempts, lastRecoverAt) is deliberately NOT reset by a
// LinkDown/LinkUp: the reconnect itself produces those events, and a budget
// they refill is no budget (B16 lesson 4).
type recoveryState struct {
	lastVerdictZombie bool
	lastAt            time.Time

	verdict       string
	since         time.Time
	attempts      []time.Time
	lastRecoverAt time.Time
	recoveryNote  string
	pausedLogged  bool
}

// state returns the client's record, creating it.
func (g *Guard) state(client string) *recoveryState {
	g.recMu.Lock()
	defer g.recMu.Unlock()
	st, ok := g.recoveries[client]
	if !ok {
		st = &recoveryState{}
		g.recoveries[client] = st
	}
	return st
}

// SetDataSink installs the per-client data-plane publisher. Call before Start.
func (g *Guard) SetDataSink(fn func(events.TunnelDataStat)) { g.dataSink = fn }

// SetRecovery installs the reconnect request and its mode ("reconnect" |
// "alert"). Call before Start.
func (g *Guard) SetRecovery(mode string, fn func(client, reason string)) {
	g.recoverMode, g.recoverFn = mode, fn
}

// SetCheckInterval sets the background re-check while Up; <=0 = triggers
// only. Call before Start.
func (g *Guard) SetCheckInterval(d time.Duration) { g.checkInterval = d }

// New builds a Guard with production PS shell-out and admin check.
func New(log LogFn) *Guard {
	if log == nil {
		log = func(string, string) {}
	}
	return &Guard{
		log:         log,
		runPSFn:     runPS,
		elevatedFn:  admin.IsElevated,
		nowFn:       time.Now,
		probeFn:     nativeProbe,
		sleepFn:     cancellableSleep,
		nativeReads: true,
		gwFn:        nativeGateway,
		tcpFn:       nativeTCP,
		recoverMode: recoverAlert,
		recoveries:  make(map[string]*recoveryState),
		targets:     map[string]targetNote{},
	}
}

// SetOfflineGate installs the uplink check probeOnce consults first. Call
// before Start.
func (g *Guard) SetOfflineGate(fn func() bool) {
	g.offlineFn = fn
}

// nativeProbe sends the UDP:53 query out through the adapter under test, pinning
// the interface instead of letting the routing table choose.
//
// This is the load-bearing half of the B112 fix. The old probe shelled out to
// PowerShell and let the routing table pick the interface — which sent it into
// sing-box's TUN, where port 53 is hijacked and answered locally for EVERY
// destination. The probe therefore reported "reachable" unconditionally and this
// entire guard silently stopped detecting anything.
//
// A probe issued from a spawned powershell.exe could not have been fixed by
// exempting it in sing-box's routing either: the process name to exempt would
// have been powershell.exe, which is far too broad to be safe. Hence native Go.
func nativeProbe(ctx context.Context, ip string, ifIndex int) bool {
	ok, _ := dnsprobe.Query(ctx, ip, uint32(ifIndex), probeTimeout)
	return ok
}

// cancellableSleep is the production sleepFn: a time.After-driven wait
// that returns early with ctx.Err() if the context cancels first.
func cancellableSleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// TunnelClient is a slim view of one tunnel-shaped client extracted
// from the config. Kind drives kind-specific recovery (Step 3): for
// example, openvpn restart-service includes Stop-Process openvpn.exe
// because Stop-Service alone does not kill the GUI-spawned child
// process (B13.5).
type TunnelClient struct {
	Name    string
	Adapter string
	Kind    string
	// Aliases are the other configured clients on the same adapter (one
	// session, two config entries — e.g. a run_by=user GUI entry next to the
	// run_by=cli one). They get the same data-plane verdict on their cards.
	Aliases []string
	// CanReconnect: Name's activator can drop and rebuild the session itself
	// (run_by=cli / master). run_by=user sessions belong to the user.
	CanReconnect bool
}

// TunnelsForConfig returns one entry per adapter of the Type:tunnel clients.
// When several clients share an adapter, the one the supervisor can act
// through is the entry's Name (cli before master before user, then by name —
// deterministic, unlike map order) and the rest are its Aliases.
func TunnelsForConfig(cfg *config.Config) []TunnelClient {
	if cfg == nil {
		return nil
	}
	byAdapter := map[string][]string{}
	var order []string
	for name, spec := range cfg.Clients {
		if spec.Type != config.TypeTunnel {
			continue
		}
		adapter := strings.TrimSpace(spec.Adapter)
		if adapter == "" {
			continue
		}
		if _, ok := byAdapter[adapter]; !ok {
			order = append(order, adapter)
		}
		byAdapter[adapter] = append(byAdapter[adapter], name)
	}
	sort.Strings(order)
	rank := func(name string) int {
		switch config.NormalizeRunBy(cfg.Clients[name].RunBy) {
		case config.RunByCLI:
			return 0
		case config.RunByMaster:
			return 1
		}
		return 2
	}
	out := make([]TunnelClient, 0, len(order))
	for _, adapter := range order {
		names := byAdapter[adapter]
		sort.Slice(names, func(i, j int) bool {
			if rank(names[i]) != rank(names[j]) {
				return rank(names[i]) < rank(names[j])
			}
			return names[i] < names[j]
		})
		actor := names[0]
		spec := cfg.Clients[actor]
		out = append(out, TunnelClient{
			Name:         actor,
			Adapter:      adapter,
			Kind:         strings.ToLower(strings.TrimSpace(spec.Kind)),
			Aliases:      append([]string(nil), names[1:]...),
			CanReconnect: rank(actor) < 2,
		})
	}
	return out
}

// CheckAndRecover is the legacy one-shot entry point. It is preserved
// for backward compatibility and for tests that exercise the probe +
// recovery logic without the runtime watcher. Production code prefers
// Start(), which runs CheckAndRecover internally as the startup probe
// before spawning per-adapter watchers.
//
// Best-effort: never returns an error; per-client failures are logged.
// Skips entirely if the process is not elevated.
func (g *Guard) CheckAndRecover(ctx context.Context, clients []TunnelClient) {
	if elevated, err := g.elevatedFn(); err == nil && !elevated {
		g.log(LevelWarn, fmt.Sprintf("%s: process is NOT elevated — health-check requires admin; skipping.", logPrefix))
		return
	}
	if len(clients) == 0 {
		return
	}
	g.log(LevelInfo, fmt.Sprintf("%s: checking %d tunnel client(s) for zombie state", logPrefix, len(clients)))
	for _, c := range clients {
		g.probeOnce(ctx, nil, c)
	}
}

// ---- PowerShell helpers (mirrored from dnscleanup) -----------------

// queryAdapter / queryDNS: production answers both natively (nativeReads,
// winnet.AdapterStateByAlias / InterfaceDNSServersByIndex) — two PowerShell
// children per tunnel at startup and on every LinkUp before (B159). The
// PowerShell forms remain for the tests' stubs.
func (g *Guard) queryAdapter(ctx context.Context, alias string) (string, int, error) {
	if g.nativeReads {
		st, err := winnet.AdapterStateByAlias(alias)
		if err != nil {
			return "", 0, err
		}
		return st.Status, st.IfIndex, nil
	}
	cmd := fmt.Sprintf(
		"$a=Get-NetAdapter -Name '%s' -IncludeHidden -ErrorAction Stop; \"$($a.Status)|$($a.ifIndex)\"",
		psquote.Escape(alias))
	out, err := g.runPSFn(ctx, cmd)
	if err != nil {
		return "", 0, err
	}
	parts := strings.SplitN(strings.TrimSpace(out), "|", 2)
	if len(parts) != 2 {
		return "", 0, fmt.Errorf("unexpected adapter probe output: %q", out)
	}
	idx, err := strconv.Atoi(strings.TrimSpace(parts[1]))
	if err != nil {
		return "", 0, fmt.Errorf("parse ifIndex %q: %w", parts[1], err)
	}
	return strings.TrimSpace(parts[0]), idx, nil
}

func (g *Guard) queryDNS(ctx context.Context, ifIndex int) ([]string, error) {
	if g.nativeReads {
		return winnet.InterfaceDNSServersByIndex(ifIndex)
	}
	cmd := fmt.Sprintf(
		"@((Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses) + "+
			"@((Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses) -join ','",
		ifIndex, ifIndex)
	out, err := g.runPSFn(ctx, cmd)
	if err != nil {
		return nil, err
	}
	raw := strings.TrimSpace(out)
	if raw == "" {
		return nil, nil
	}
	var list []string
	for _, item := range strings.Split(raw, ",") {
		ip := strings.TrimSpace(item)
		if ip != "" {
			list = append(list, ip)
		}
	}
	return list, nil
}

// dnsVerdict probes only the PRIVATE (RFC 1918) DNS targets in the
// list. Public DNS (e.g. 77.88.8.8 Yandex, 1.1.1.1, 8.8.8.8) are
// excluded because they are reachable via any interface — including
// the physical Wi-Fi, which produces a false positive "tunnel healthy"
// for a broken VPN. Only internal subnets actually depend on the
// tunnel being functional, so they are the meaningful probe target.
//
// Returns Unreachable (zombie) iff there is at least one private DNS in
// the list AND none of them answer. A list with no private targets is
// Indeterminate: tunnel health cannot be told from this signal alone,
// and recovery on a guessed state is more dangerous than missing a
// zombie.
//
// Every probe is pinned to ifIndex — the adapter of the client under
// test — so it measures "can THIS tunnel reach its DNS", not "can this
// machine reach that address somehow" (B112). A positive result is then
// validated against the canary: if an address that cannot host a DNS
// server answers, the channel is answering for everything and no
// positive means anything. See internal/dnsprobe.
func (g *Guard) dnsVerdict(ctx context.Context, ifIndex int, dnsAddrs []string) dnsprobe.Verdict {
	hadPrivate := false
	for _, ip := range dnsAddrs {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		// fec0:: legacy IPv6 site-local fallback — Windows auto-gen,
		// never a real target.
		if strings.HasPrefix(strings.ToLower(ip), "fec0:") {
			continue
		}
		if !isPrivateIPv4(ip) {
			continue
		}
		hadPrivate = true
		// UDP RFC-1035 probe (B16 fix 2026-05-27) — see internal/dnsprobe
		// for why TCP:53 was fundamentally wrong here.
		if g.probeFn(ctx, ip, ifIndex) {
			if g.probeChannelHijacked(ctx, ifIndex) {
				return dnsprobe.Indeterminate
			}
			return dnsprobe.Reachable
		}
	}
	// No private DNS to probe → can't determine zombie-ness.
	if !hadPrivate {
		return dnsprobe.Indeterminate
	}
	// Every private target stayed silent. No canary check needed: a
	// hijacker would have answered.
	return dnsprobe.Unreachable
}

// probeChannelHijacked validates a positive probe result: it asks an address
// that cannot host a DNS server whether it has a DNS server. If it says yes,
// the channel is answering for everything and no positive means anything.
//
// With a pinned probe this should never fire — that is the point of pinning.
// It stays as a tripwire: if the pin is ever lost (a caller passing ifIndex 0,
// a future refactor back to the routing table, some other local interceptor),
// the guard says so instead of going quietly green again. Cheap insurance
// against re-learning B112 the expensive way.
//
// The WARN fires once per session — the check runs on every healthy probe, and
// a per-tick warning would drown the log it is trying to make legible.
func (g *Guard) probeChannelHijacked(ctx context.Context, ifIndex int) bool {
	if !g.probeFn(ctx, dnsprobe.CanaryIP, ifIndex) {
		return false
	}
	g.hijackOnce.Do(func() {
		g.log(LevelWarn, fmt.Sprintf(
			"%s: canary %s answered a DNS query — UDP:53 is being intercepted for every destination, "+
				"so DNS reachability cannot be measured from this host. "+
				"Zombie detection is SUSPENDED: the probe cannot tell a live tunnel from a dead one.",
			logPrefix, dnsprobe.CanaryIP))
	})
	return true
}

// isPrivateIPv4 returns true for RFC 1918 ranges:
//
//	10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
//
// plus 169.254.0.0/16 (link-local, also not meaningful as a public probe).
// Public addresses, IPv6, malformed strings — all return false.
func isPrivateIPv4(s string) bool {
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 4 {
		return false
	}
	b := [4]int{}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
		b[i] = n
	}
	switch {
	case b[0] == 10:
		return true
	case b[0] == 172 && b[1] >= 16 && b[1] <= 31:
		return true
	case b[0] == 192 && b[1] == 168:
		return true
	case b[0] == 169 && b[1] == 254:
		return true
	}
	return false
}

func runPS(ctx context.Context, command string) (string, error) {
	cmd := exec.CommandContext(ctx, sysexe.Path("powershell"),
		"-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
		"-Command", command)
	out, err := boundedexec.CombinedOutput(ctx, cmd)
	if err != nil {
		return string(out), fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
