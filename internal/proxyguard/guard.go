// Package proxyguard keeps the WinINET HKCU ProxyOverride list in sync with
// the routing rules of the active profile so that browsers and other WinINET
// clients (Edge, Chrome, IE, most .NET apps) bypass the local SOCKS/mixed
// proxy for hostnames whose traffic the user expects to flow via a
// tunnel-shape outbound (OpenVPN TAP, Cisco AnyConnect, AmneziaWG …).
//
// Background — the B17 / B18 case:
//
//	When the active profile contains a proxy-self-tun client (Karing, v2rayN,
//	Hiddify, Throne, Happ) configured as the Windows system proxy, every WinINET
//	app sends every request to that loopback proxy unless the destination
//	hostname matches one of the ProxyOverride entries. The loopback proxy
//	then has to resolve and route on its own, *outside* sing-box. For
//	internal corporate names (`*.corp-y.example`, `*.corp-x.example` …) that
//	rely on a tunnel-bound DNS server and a tunnel-bound outbound, the
//	loopback proxy's public DNS returns NXDOMAIN and the request fails —
//	even though sing-box's TUN routing would have handled it correctly.
//
//	Adding `*.corp-y.example;*.corp-x.example` (etc.) to ProxyOverride makes
//	WinINET skip the loopback proxy for those names, the OS network stack
//	resolves them via sing-box-tun-DNS, and the OS routing table sends the
//	packets through the OpenVPN / AnyConnect adapter.
//
// Karing actively rewrites the ProxyOverride registry value on its own
// reconnects, so a single Acquire is not enough — WatchRuntime re-checks
// on a fixed interval and re-appends the guarded entries whenever they go
// missing. The package never removes user-supplied entries, only appends
// missing guarded entries, and leaves the list untouched on Release: the
// extra entries are harmless for normal use and surviving a watchdog
// crash leaves the user's apps in the correct state.
package proxyguard

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/regwatch"
)

// LogFn is a minimal logging seam, matching the wintunguard / dnscleanup
// shape. Levels are the small string-set below.
type LogFn func(level, msg string)

const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

const logPrefix = "proxyguard"

// watchInterval is the cadence at which WatchRuntime re-checks ProxyOverride.
// Karing rewrites the value on its own reconnects (observed every few
// minutes during a long session) so a coarser interval would let apps
// time out before we patch the registry. 30 s is the same cadence used by
// dnscleanup's adapter watcher.
//
// Now used by the polling fallback path (`pollLoop`) and as the default
// `safetyInterval` for the event-driven WatchRuntime backup ticker.
const watchInterval = 30 * time.Second

// winINETKeyPath is the HKCU subkey containing ProxyEnable / ProxyServer /
// ProxyOverride. Mirrored from guard_windows.go so the event-driven
// WatchRuntime can build a regwatch.Spec without importing the registry
// package (which is Windows-only).
const winINETRegPath = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// debounceWindow trailing-edge collapses bursts of registry writes to one
// Acquire call. Karing writes ProxyEnable + ProxyServer + ProxyOverride
// in quick succession on reconnect; without debounce we'd re-Acquire 3
// times in a 50 ms span. 250 ms matches nrptguard and is well below the
// previous 30 s polling floor.
const debounceWindow = 250 * time.Millisecond

// Guard owns the in-process proxy-override watch session for one
// watchdog process. Methods are safe for concurrent calls.
type Guard struct {
	log          LogFn
	proxyStateF  func() (proxyState, error)
	readF        func() (string, error)
	writeF       func(string) error
	writeServerF func(string) error
	notifyF      func()

	// pilotProxy, when set, is the loopback address the system proxy is forced
	// to point at (see redirectSystemProxy). Empty disables the behaviour.
	pilotProxy string

	// regwatchSrc is the event-driven RegNotifyChangeKeyValue source.
	// Production binds to regwatch.Native(); tests inject a stub. When
	// Watch returns an error or FellBack(true), WatchRuntime degrades
	// to pollLoop (verbatim pre-B82 behaviour).
	regwatchSrc regwatch.Source

	// safetyInterval is the cadence of the defense-in-depth backup
	// ticker that runs alongside the event-driven path. Defaults to
	// watchInterval (30 s) — same as the pollLoop fallback. Kept as a
	// field (not a const) so tests can shrink it to fire within ms.
	safetyInterval time.Duration

	mu          sync.Mutex
	lastWritten string
}

// proxyState is the slice of WinINET HKCU values Guard cares about.
// Read in one shot from registry to avoid TOCTOU between enable/server
// reads.
type proxyState struct {
	Enable bool
	Server string
}

// New builds a Guard wired to the native HKCU registry implementation on
// Windows; on other platforms the seams return errors and Acquire is a
// silent no-op. Pass nil log to disable logging.
func New(log LogFn) *Guard {
	if log == nil {
		log = func(string, string) {}
	}
	return &Guard{
		log:            log,
		proxyStateF:    nativeProxyState,
		readF:          nativeReadOverride,
		writeF:         nativeWriteOverride,
		writeServerF:   nativeWriteProxyServer,
		notifyF:        nativeNotifyInternetSettingsChanged,
		regwatchSrc:    regwatch.Native(),
		safetyInterval: watchInterval,
	}
}

// DomainsForConfig collects unique `domain_suffix` entries from the active
// profile's routing rules whose outbound resolves to a tunnel-shape client
// (i.e. a client that is NOT proxy-self-tun and not direct/block). Those
// are exactly the hostnames whose traffic must bypass the WinINET loopback
// proxy so the OS routes them through sing-box's TUN to the correct
// bind_interface.
//
// Entries are normalized into Windows WinINET bypass wildcards (`*.X`)
// and returned sorted/deduped. Returns nil when no relevant rules apply.
func DomainsForConfig(cfg *config.Config, profile string) []string {
	if cfg == nil {
		return nil
	}
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	if profile != "" {
		if _, ok := cfg.Profiles[profile]; !ok {
			profile = cfg.DefaultProfile
		}
	}

	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		s = strings.TrimPrefix(s, ".")
		if s == "" {
			return
		}
		key := strings.ToLower("*." + s)
		seen[key] = true
	}

	for _, rule := range cfg.Routing.Rules {
		outbound := strings.TrimSpace(rule.Outbound)
		clientName, ok := strings.CutPrefix(outbound, "via:")
		if !ok {
			continue
		}
		spec, ok := cfg.Clients[clientName]
		if !ok {
			continue
		}
		if config.IsProxySelfTunKind(spec.Kind) {
			// Proxy-self-tun outbounds ARE the loopback proxy — sending
			// traffic to them through the proxy itself is the intended
			// path, no bypass entry needed.
			continue
		}
		for _, suffix := range rule.Match.DomainSuffix {
			add(suffix)
		}
	}

	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Acquire is the one-shot patch: read WinINET HKCU; if the user has a
// loopback proxy enabled, ensure each entry of `domains` is present in
// ProxyOverride and apply a configured redirection target independently of
// those entries. Missing entries are appended (existing user entries are
// preserved). All non-fatal conditions (proxy disabled, external proxy,
// registry read errors, …) log INFO/WARN and return without mutating.
func (g *Guard) Acquire(ctx context.Context, domains []string) {
	if len(domains) == 0 && !g.hasPilotProxy() {
		return
	}
	state, err := g.proxyStateF()
	if err != nil {
		g.log(LevelInfo, fmt.Sprintf("%s: WinINET state read failed: %v — skipping", logPrefix, err))
		return
	}
	if !state.Enable {
		g.log(LevelInfo, fmt.Sprintf("%s: WinINET proxy disabled — nothing to guard (will recheck periodically)", logPrefix))
		return
	}
	server := strings.TrimSpace(state.Server)
	if server == "" {
		g.log(LevelInfo, fmt.Sprintf("%s: WinINET ProxyServer empty — skipping", logPrefix))
		return
	}
	if !isLoopbackProxy(server) {
		g.log(LevelInfo, fmt.Sprintf("%s: WinINET ProxyServer=%q is not loopback — leaving ProxyOverride alone (user-managed external proxy)", logPrefix, server))
		return
	}

	// Repoint a loopback system proxy that aims past the pilot. An underlay GUI
	// with "set system proxy automatically" writes its own port here on every
	// core restart, and every WinINET client then leaves through that underlay
	// with none of the pilot's routing applied. Turning the setting off loses
	// to the GUI, which simply writes it again; pointing it INSIDE the pilot
	// wins without a fight, because the GUI's intent (a working system proxy)
	// is satisfied and the traffic still lands in routing.rules.
	if server = g.redirectSystemProxy(server); server == "" || len(domains) == 0 {
		return
	}

	raw, err := g.readF()
	if err != nil {
		g.log(LevelWarn, fmt.Sprintf("%s: read ProxyOverride failed: %v", logPrefix, err))
		return
	}
	merged, added := mergeOverride(raw, domains)
	if len(added) == 0 {
		return
	}

	g.mu.Lock()
	defer g.mu.Unlock()
	if err := g.writeF(merged); err != nil {
		g.log(LevelWarn, fmt.Sprintf("%s: write ProxyOverride failed: %v (manual remedy: append %s in Internet Options → Connections → LAN Settings → Advanced → Exceptions)", logPrefix, err, strings.Join(added, ";")))
		return
	}
	g.lastWritten = merged
	if g.notifyF != nil {
		g.notifyF()
	}
	g.log(LevelInfo, fmt.Sprintf("%s: appended %d entry/-ies to ProxyOverride: %s (WinINET apps will now bypass %s for these names)", logPrefix, len(added), strings.Join(added, ", "), server))
}

// WatchRuntime re-runs Acquire whenever HKCU\...\Internet Settings is
// mutated (Karing rewrites ProxyOverride on every reconnect — observed
// every few minutes during a long session). Returns when ctx is done.
//
// Path:
//  1. Arm a kernel RegNotifyChangeKeyValue subscription on the WinINET
//     HKCU key with WatchSubtree=true so connection-specific overrides
//     under Connections\<adapter> also wake us.
//  2. Trailing-edge debounce 250 ms — Karing's reconnect writes
//     ProxyEnable + ProxyServer + ProxyOverride in a single burst.
//  3. Defense-in-depth: a `safetyInterval` ticker (default 30 s) re-runs
//     Acquire even if the event-driven path silently dies (e.g. an
//     ERROR_NOT_SUPPORTED on a hardened SKU, or a Cancel-race that lost
//     the re-arm). Same cadence as the pre-B82 pollLoop.
//
// Setup failure (Watch returns err or FellBack(true)) → log INFO and
// fall back to pollLoop verbatim. This keeps behaviour byte-identical
// to pre-B82 in degraded environments.
func (g *Guard) WatchRuntime(ctx context.Context, domains []string) {
	if len(domains) == 0 && !g.hasPilotProxy() {
		return
	}

	// Native() on non-Windows always returns FellBack(true); New()
	// installs Native() by default so this short-circuits the entire
	// event-driven path on non-Windows without per-platform code here.
	if g.regwatchSrc == nil {
		g.pollLoop(ctx, domains)
		return
	}

	events, fellBack, err := g.regwatchSrc.Watch(ctx, regwatch.Spec{
		Root:         winINETRegRoot,
		Path:         winINETRegPath,
		Filter:       regwatch.LastSet,
		WatchSubtree: true,
	})
	if err != nil || bool(fellBack) {
		// Setup failed or platform stub — log once and degrade. INFO,
		// not WARN: regwatch stub on non-Windows is the expected path
		// for unit tests, and a hardened-SKU fallback is a known
		// degradation, not a malfunction.
		if err != nil {
			g.log(LevelInfo, fmt.Sprintf("%s: regwatch setup failed, falling back to polling: %v", logPrefix, err))
		} else {
			g.log(LevelInfo, fmt.Sprintf("%s: regwatch reported FellBack, falling back to polling", logPrefix))
		}
		g.pollLoop(ctx, domains)
		return
	}

	debounced := regwatch.Debounce(ctx, events, debounceWindow)

	safety := time.NewTicker(g.safetyInterval)
	defer safety.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-debounced:
			if !ok {
				// regwatch closed (ctx-cancel or runtime error in the
				// owner goroutine). Honour ctx if it's also done;
				// otherwise degrade to polling for the remainder.
				if ctx.Err() != nil {
					return
				}
				g.log(LevelInfo, fmt.Sprintf("%s: regwatch channel closed unexpectedly, falling back to polling", logPrefix))
				g.pollLoop(ctx, domains)
				return
			}
			g.Acquire(ctx, domains)
		case <-safety.C:
			g.Acquire(ctx, domains)
		}
	}
}

// pollLoop is the pre-B82 polling implementation, preserved verbatim as
// the fallback path when the event-driven WatchRuntime cannot arm a
// regwatch subscription (non-Windows builds, hardened SKU, setup
// failure). Re-runs Acquire on a fixed `watchInterval` cadence until ctx
// is cancelled.
func (g *Guard) pollLoop(ctx context.Context, domains []string) {
	ticker := time.NewTicker(watchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.Acquire(ctx, domains)
		}
	}
}

// SetPilotProxy enables system-proxy redirection and names the address to
// publish (e.g. "127.0.0.1:3067", a mixed inbound of the pilot). Empty
// disables the behaviour, which is the default: rewriting a user-visible
// Windows setting is opt-in.
func (g *Guard) SetPilotProxy(addr string) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.pilotProxy = strings.TrimSpace(addr)
}

func (g *Guard) hasPilotProxy() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.pilotProxy != ""
}

// redirectSystemProxy returns the address the system proxy should be treated
// as pointing at, rewriting the registry when it aims somewhere that is not
// the pilot. Returns "" when the caller should stop processing this pass (a
// failed write leaves the setting as the user found it).
func (g *Guard) redirectSystemProxy(server string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	want := g.pilotProxy

	if want == "" || strings.EqualFold(server, want) {
		return server
	}
	if g.writeServerF == nil {
		return server
	}

	if err := g.writeServerF(want); err != nil {
		g.log(LevelWarn, fmt.Sprintf("%s: system proxy points at %s (not the pilot) and rewriting it failed: %v", logPrefix, server, err))
		return ""
	}
	if g.notifyF != nil {
		// Without this the clients that already read the old address keep it
		// until they restart -- the exact reason a stale address kept a browser
		// outside the pilot for an hour (2026-09-15).
		g.notifyF()
	}
	g.log(LevelWarn, fmt.Sprintf("%s: system proxy pointed at %s, which is outside the pilot — repointed to %s so its clients ride pilot routing", logPrefix, server, want))
	return want
}

// mergeOverride parses raw (semicolon-separated WinINET bypass list) and
// returns a merged value with each `want` entry appended exactly once if
// it is not already present. Comparison is case-insensitive. Returns the
// list of entries that were actually added.
func mergeOverride(raw string, want []string) (merged string, added []string) {
	entries := splitOverride(raw)
	seen := map[string]bool{}
	for _, e := range entries {
		seen[strings.ToLower(strings.TrimSpace(e))] = true
	}
	for _, w := range want {
		w = strings.TrimSpace(w)
		if w == "" {
			continue
		}
		if seen[strings.ToLower(w)] {
			continue
		}
		entries = append(entries, w)
		seen[strings.ToLower(w)] = true
		added = append(added, w)
	}
	return strings.Join(entries, ";"), added
}

// splitOverride tolerates the assorted WinINET bypass formats: entries
// can be separated by `;`, whitespace, or both. Empty entries are
// dropped. The order is preserved.
func splitOverride(raw string) []string {
	if raw == "" {
		return nil
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ';', ' ', '\t', '\n', '\r':
			return true
		}
		return false
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		f = strings.TrimSpace(f)
		if f != "" {
			out = append(out, f)
		}
	}
	return out
}

// isLoopbackProxy reports whether the WinINET ProxyServer string points at
// 127.0.0.1 / ::1 / localhost (any port). Accepts the four common formats:
// "host:port", "scheme://host:port", "http=host:port;https=host:port",
// and bare "host" (no port). IPv6 hosts may be given in bracketed form
// (e.g. "[::1]:1080"); naive LastIndexByte(':') would split inside the
// address and miss the match, so use net.SplitHostPort.
func isLoopbackProxy(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	if strings.ContainsAny(s, "=;") {
		// ProxyServer is replaced as a whole. A single external entry
		// makes the whole setting user-managed.
		found := false
		for _, part := range strings.Split(s, ";") {
			if strings.TrimSpace(part) == "" {
				continue
			}
			if eq := strings.IndexByte(part, '='); eq >= 0 {
				part = part[eq+1:]
			}
			if !isLoopbackProxy(part) {
				return false
			}
			found = true
		}
		return found
	}
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
		if slash := strings.IndexByte(s, '/'); slash >= 0 {
			s = s[:slash]
		}
	}
	host, _, err := net.SplitHostPort(s)
	if err != nil {
		// Bare host (no port) or bracketed IPv6 without port — strip
		// brackets manually and fall through.
		host = s
		if len(host) >= 2 && host[0] == '[' && host[len(host)-1] == ']' {
			host = host[1 : len(host)-1]
		}
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	return false
}
