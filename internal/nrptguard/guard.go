// Package nrptguard keeps the Windows Name Resolution Policy Table (NRPT)
// populated with a fixed set of namespace → internal-DNS bindings for the
// lifetime of the watchdog session.
//
// Background — the B18 / NRPT case:
//
//	Internal corporate DNS (e.g. 192.0.2.53 for `.corp-y.example`) is not
//	reachable via the default Windows resolver path when sing-box's TUN
//	owns the route to it but the resolver still queries every adapter's
//	configured DNS in parallel. An NRPT rule pins resolution of a given
//	namespace to a specific set of nameservers, bypassing the
//	parallel-query-all behavior and letting sing-box route the DNS
//	traffic through the correct outbound.
//
//	The NRPT entries are usually created manually via:
//
//	    Add-DnsClientNrptRule -Namespace '.corp-y.example' `
//	        -NameServers '192.0.2.53','192.0.2.52'
//
//	but Windows wipes the table on every reboot (NRPT is volatile;
//	Group Policy or a startup script is the only persistent option).
//	For a desktop machine without GPO control, the watchdog re-applies
//	the desired rules at startup (Acquire) and re-checks them every 30s
//	via WatchRuntime — the same cadence as proxyguard.
//
// Lifecycle mirrors proxyguard:
//
//   - New(log) — build a Guard wired to the native PowerShell runner.
//   - Acquire(ctx, rules) — reconcile the namespaces the config declares:
//     Add-DnsClientNrptRule for a missing namespace, Set-DnsClientNrptRule
//     when the existing rule's server list (content AND order — order is
//     the resolver's real fallback order) drifted from the desired one.
//     Namespaces the config does not declare are never touched, and no
//     rule is ever removed. Idempotent: a matching table is a no-op.
//   - WatchRuntime(ctx, rules) — event-driven re-Acquire (regwatch) with a
//     30s safety ticker, plus a kick from SetClientDown.
//   - SetClientDown(client, down) — the fail-closed verdict feed: a rule
//     with `client:` drops its `client_name_servers` while that client is
//     confirmed down (the corp resolvers behind a dead tunnel would cost
//     the Windows resolver ~5 s each after an empty answer) and gets them
//     back on the first Up.
//   - Release() — intentional no-op. The whole point of this package is to
//     keep NRPT alive across watchdog restarts: removing rules on shutdown
//     would defeat the purpose. The OS itself owns NRPT cleanup (reboot).
//
// Windows-only by design — Get-DnsClientNrptRule / Add-DnsClientNrptRule
// are PowerShell cmdlets shipped with the DnsClient module. On other
// platforms the runPSFn seam errors out and Acquire becomes a silent
// no-op (parallel to proxyguard.guard_other.go).
package nrptguard

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/psquote"
	"singbox-watchdog/internal/regwatch"
	"singbox-watchdog/internal/sysexe"
	"singbox-watchdog/internal/winnet"
)

// LogFn is the minimal logging seam, matching proxyguard / wintunguard /
// dnscleanup. Levels are the same small string-set.
type LogFn func(level, msg string)

const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

const logPrefix = "nrptguard"

// watchInterval is the cadence at which the polling fallback re-checks
// NRPT. Matches proxyguard.watchInterval (30s) — short enough that a
// missing rule does not leak resolution attempts to the default-route
// DNS for more than ~half a minute, long enough that the per-tick
// PowerShell shell-out is negligible.
//
// After B82 (event-driven regwatch) the primary trigger is a
// RegNotifyChangeKeyValue wake; `watchInterval` is read only by
// `pollLoop`, which runs as the regwatch-setup-failure fallback. The
// var (not const) is still required by `TestWatchRuntime_TickReAcquiresMissing`
// to fire ticks within milliseconds — that test exercises the fallback
// path explicitly by forcing the regwatch source to error.
var watchInterval = 30 * time.Second

// debounceWindow collapses a burst of registry-write notifications into
// a single trailing-edge re-Acquire. 250ms matches the proxyguard /
// PLAN.EVENT-DRIVEN-WATCHERS B82 choice: long enough to absorb a
// multi-row Remove-DnsClientNrptRule sweep (each row triggers a separate
// REG_NOTIFY_CHANGE_NAME wake), short enough that an external write is
// reflected in NRPT within ~500ms of being observed.
var debounceWindow = 250 * time.Millisecond

// defaultSafetyInterval is the defense-in-depth backup ticker cadence
// used when the event-driven path is live. Equal to watchInterval (30s)
// — the regwatch source could go quiet after a thread-migration race or
// a hardened-SKU permission revoke; the safety ticker re-Acquires
// regardless so a silent regwatch failure does not extend NRPT drift
// beyond the legacy poll cadence.
const defaultSafetyInterval = 30 * time.Second

// Guard owns the in-process NRPT watch session. Methods are safe for
// concurrent calls.
type Guard struct {
	log LogFn

	// runPSFn — seam for tests. Production binds to runPS.
	runPSFn func(ctx context.Context, command string) (string, error)

	// nativeListFn reads the NRPT table without PowerShell (winnet.NRPTRules,
	// see listRules). nil = read through runPSFn (tests).
	nativeListFn func() ([]winnet.NRPTRule, error)

	// regwatchSrc is the event-driven registry watcher used by
	// WatchRuntime. Production binds to regwatch.Native(); tests swap
	// in a stub source that fires events on demand (or returns an
	// error to exercise the pollLoop fallback path).
	regwatchSrc regwatch.Source

	// safetyInterval is the defense-in-depth backup ticker cadence in
	// the event-driven path. Tests shrink this to milliseconds.
	safetyInterval time.Duration

	// clientDown is the fail-closed verdict per client (true = confirmed
	// down), fed by SetClientDown; kick wakes the watch loop so a verdict
	// change is reconciled at once instead of on the next safety tick.
	mu         sync.Mutex
	clientDown map[string]bool
	kick       chan struct{}
}

// New builds a Guard wired to the native PowerShell runner. Pass nil log
// to disable logging.
func New(log LogFn) *Guard {
	if log == nil {
		log = func(string, string) {}
	}
	return &Guard{
		log:            log,
		runPSFn:        runPS,
		nativeListFn:   winnet.NRPTRules,
		regwatchSrc:    regwatch.Native(),
		safetyInterval: defaultSafetyInterval,
		clientDown:     map[string]bool{},
		kick:           make(chan struct{}, 1),
	}
}

// SetClientDown records one client's fail-closed verdict and kicks the
// watch loop when it changed. Safe to call from any goroutine; never
// blocks (the kick channel is buffered and a pending kick is enough).
func (g *Guard) SetClientDown(client string, down bool) {
	g.mu.Lock()
	prev, had := g.clientDown[client]
	if had && prev == down {
		g.mu.Unlock()
		return
	}
	g.clientDown[client] = down
	g.mu.Unlock()
	select {
	case g.kick <- struct{}{}:
	default:
	}
}

// effectiveRules applies the client gates to the desired rules: a rule
// whose client is confirmed down keeps only GatedNameServers.
func (g *Guard) effectiveRules(rules []config.NRPTRule) []config.NRPTRule {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]config.NRPTRule, 0, len(rules))
	for _, r := range rules {
		if r.Client != "" && g.clientDown[r.Client] {
			r.NameServers = r.GatedNameServers()
		}
		out = append(out, r)
	}
	return out
}

// RulesForConfig projects cfg.NRPT.Rules into the runtime shape consumed
// by Acquire/WatchRuntime. Entries with an empty Namespace or no
// NameServers are dropped (the guard treats them as malformed). The
// result is sorted by namespace for stable iteration in logs.
//
// Mirrors proxyguard.DomainsForConfig: a thin projection helper that
// callers use to bridge config → guard without leaking config types into
// the guard's signature.
func RulesForConfig(cfg *config.Config) []config.NRPTRule {
	if cfg == nil {
		return nil
	}
	out := make([]config.NRPTRule, 0, len(cfg.NRPT.Rules))
	for _, r := range cfg.NRPT.Rules {
		ns := normalizeNamespace(r.Namespace)
		if ns == "" {
			continue
		}
		servers := normalizeServers(r.NameServers)
		if len(servers) == 0 {
			continue
		}
		out = append(out, config.NRPTRule{
			Namespace:         ns,
			NameServers:       servers,
			Client:            strings.TrimSpace(r.Client),
			ClientNameServers: normalizeServers(r.ClientNameServers),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Namespace < out[j].Namespace })
	return out
}

// Acquire is the one-shot reconcile. Enumerate existing NRPT rules via
// Get-DnsClientNrptRule; for each desired rule (after the client gates)
// whose namespace is absent, Add-DnsClientNrptRule; whose namespace exists
// with a different server list (content or order), Set-DnsClientNrptRule
// on that rule. Namespaces the config does not declare are never touched
// and nothing is ever removed (parallel to proxyguard's "never delete user
// entries" rule); a duplicated namespace is updated on its first rule and
// reported.
//
// Per-rule failures are logged and do not abort the sweep. Read failures
// (Get-DnsClientNrptRule fails, parse fails) abort with a WARN — writing
// blindly without a current snapshot would create duplicates.
func (g *Guard) Acquire(ctx context.Context, rules []config.NRPTRule) {
	if len(rules) == 0 {
		return
	}
	rules = g.effectiveRules(rules)
	existing, err := g.listRules(ctx)
	if err != nil {
		g.log(LevelWarn, fmt.Sprintf("%s: Get-DnsClientNrptRule failed: %v — skipping (will retry on next tick)", logPrefix, err))
		return
	}
	byNS := indexByNamespace(existing)
	unchanged := 0
	for _, want := range rules {
		matches := byNS[namespaceKey(want.Namespace)]
		if len(matches) == 0 {
			if err := g.addRule(ctx, want); err != nil {
				g.log(LevelWarn, fmt.Sprintf("%s: Add-DnsClientNrptRule namespace=%q servers=%v failed: %v", logPrefix, want.Namespace, want.NameServers, err))
				continue
			}
			g.log(LevelInfo, fmt.Sprintf("%s: added NRPT rule namespace=%q → %s", logPrefix, want.Namespace, strings.Join(want.NameServers, ",")))
			continue
		}
		if len(matches) > 1 {
			g.log(LevelWarn, fmt.Sprintf("%s: namespace %q has %d NRPT rules — updating the first, remove the extra copies by hand (Get-DnsClientNrptRule | ? Namespace -eq '%s')", logPrefix, want.Namespace, len(matches), want.Namespace))
		}
		cur := matches[0]
		if sameServers(cur.NameServers, want.NameServers) {
			unchanged++
			continue
		}
		if cur.Name == "" {
			g.log(LevelWarn, fmt.Sprintf("%s: namespace %q has servers %v, want %v, but the rule carries no Name — cannot Set it", logPrefix, want.Namespace, cur.NameServers, want.NameServers))
			continue
		}
		if err := g.setRule(ctx, cur.Name, want); err != nil {
			g.log(LevelWarn, fmt.Sprintf("%s: Set-DnsClientNrptRule namespace=%q servers=%v failed: %v", logPrefix, want.Namespace, want.NameServers, err))
			continue
		}
		g.log(LevelInfo, fmt.Sprintf("%s: updated NRPT rule namespace=%q: %s → %s", logPrefix, want.Namespace, strings.Join(cur.NameServers, ","), strings.Join(want.NameServers, ",")))
	}
	if unchanged == len(rules) {
		g.log(LevelInfo, fmt.Sprintf("%s: all %d NRPT rule(s) already present — no-op", logPrefix, len(rules)))
	}
}

// WatchRuntime keeps NRPT populated with the desired rules until ctx is
// cancelled. Event-driven via internal/regwatch with a 30s safety-net
// poll ticker (defense-in-depth).
//
// The watch arms RegNotifyChangeKeyValue on
// HKLM\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig
// with Filter=LastSet|Name and WatchSubtree=true. Filter rationale:
//
//   - LastSet fires on value writes inside an existing rule subkey
//     (e.g. someone editing the NameServers of one of our rules).
//   - Name fires on subkey add/delete, which is how rule deletion
//     surfaces — each NRPT rule lives in its own GUID-named subkey,
//     so Remove-DnsClientNrptRule manifests as a subkey vanishing,
//     not as a value change. Without Name we would miss deletions
//     entirely and depend on the safety ticker for recovery.
//
// HKLM access requires elevated privileges, which the watchdog already
// holds via the manifest's requireAdministrator runlevel.
//
// On every debounced wake (250ms window) and on every safety tick (30s)
// we call Acquire — which is idempotent: if every desired rule is
// already present it logs the "all already present — no-op" line and
// returns without shelling out an Add.
//
// If the regwatch source fails to arm (permission revoke on a hardened
// SKU, syscall package divergence) we fall back to pollLoop, which is
// the legacy 30s-ticker body verbatim. The pollLoop path is also the
// only path on non-Windows builds, where regwatch.Native() always
// reports FellBack(true).
func (g *Guard) WatchRuntime(ctx context.Context, rules []config.NRPTRule) {
	if len(rules) == 0 {
		return
	}

	spec := regwatch.Spec{
		Root:         nrptRegistryRoot(),
		Path:         `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`,
		Filter:       regwatch.LastSet | regwatch.Name,
		WatchSubtree: true,
	}

	events, _, err := g.regwatchSrc.Watch(ctx, spec)
	if err != nil {
		g.log(LevelInfo, fmt.Sprintf("%s: regwatch setup failed (%v); falling back to %s polling", logPrefix, err, watchInterval))
		g.pollLoop(ctx, rules)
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
				// Event source closed (ctx cancel or unrecoverable
				// runtime error). The safety ticker still keeps us
				// honest until our own ctx is cancelled.
				debounced = nil
				continue
			}
			g.Acquire(ctx, rules)
		case <-safety.C:
			g.Acquire(ctx, rules)
		case <-g.kick:
			g.Acquire(ctx, rules)
		}
	}
}

// pollLoop is the legacy 30s-ticker body, preserved verbatim as the
// fallback path when regwatch setup fails. WatchRuntime delegates here
// after logging an INFO line; non-Windows builds always reach this path
// because regwatch.Native() always reports FellBack(true) there.
//
// The body is unchanged from the pre-B82 implementation — same ticker
// cadence, same per-tick Acquire call — so the existing
// TestWatchRuntime_TickReAcquiresMissing test (which shrinks
// watchInterval to 25ms and forces the regwatch source to error out)
// continues to exercise this exact code path.
func (g *Guard) pollLoop(ctx context.Context, rules []config.NRPTRule) {
	if len(rules) == 0 {
		return
	}
	ticker := time.NewTicker(watchInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			g.Acquire(ctx, rules)
		case <-g.kick:
			g.Acquire(ctx, rules)
		}
	}
}

// Release is intentionally a no-op: NRPT rules must survive watchdog
// shutdown (otherwise a crash + restart loop would briefly de-pin every
// guarded namespace, defeating the package's purpose). The OS owns NRPT
// cleanup — at reboot the table is wiped, and the next watchdog start
// reapplies it via Acquire.
//
// The method exists so callers can wire nrptguard.Release alongside the
// other guards' Release without a special-case.
func (g *Guard) Release() {
	// no-op by design — see method doc.
}

// ---- internal helpers --------------------------------------------------

// nrptSnapshot is a parsed view of one Get-DnsClientNrptRule entry: the
// rule's Name (the handle Set-DnsClientNrptRule wants), its Namespace and
// its ordered NameServers.
type nrptSnapshot struct {
	Name        string
	Namespace   string
	NameServers []string
}

// listRules runs Get-DnsClientNrptRule and parses its output into
// nrptSnapshot rows. The PS one-liner formats each row as
// `<name>|<namespace>|<srv1>,<srv2>,...` so we can split on a fixed
// delimiter without relying on Format-Table column widths (which truncate
// long namespaces silently).
//
// -ErrorAction SilentlyContinue makes a fresh-install machine with zero
// rules return cleanly (empty output) rather than a "no rules found"
// error. We treat empty output as the "no existing rules" case.
//
// Production reads the same table straight from the registry (nativeListFn,
// winnet.NRPTRules): this read runs at startup and on every 30 s tick, and as
// a PowerShell child it cost a pwsh start, a CIM query through WmiPrvSE and a
// Defender scan twice a minute for the life of the pilot (B159). The
// PowerShell form stays as the fallback when the registry read fails, and as
// the path the tests drive.
func (g *Guard) listRules(ctx context.Context) ([]nrptSnapshot, error) {
	if g.nativeListFn != nil {
		if rules, err := g.nativeListFn(); err == nil {
			return snapshotsFromRegistry(rules), nil
		}
	}
	cmd := "Get-DnsClientNrptRule -ErrorAction SilentlyContinue | " +
		"ForEach-Object { \"$($_.Name)|$($_.Namespace)|$(($_.NameServers) -join ',')\" }"
	out, err := g.runPSFn(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return parseNrptList(out), nil
}

// snapshotsFromRegistry converts registry-read rules into the same snapshots
// parseNrptList builds from the cmdlet: Name is the rule's subkey, a rule
// with several namespaces becomes one space-joined Namespace (exactly what
// `"$($_.Namespace)"` printed), rules without a namespace are dropped.
func snapshotsFromRegistry(rules []winnet.NRPTRule) []nrptSnapshot {
	var snaps []nrptSnapshot
	for _, r := range rules {
		ns := strings.TrimSpace(strings.Join(r.Namespace, " "))
		if ns == "" {
			continue
		}
		var servers []string
		for _, s := range r.NameServers {
			if s = strings.TrimSpace(s); s != "" {
				servers = append(servers, s)
			}
		}
		snaps = append(snaps, nrptSnapshot{
			Name:        strings.TrimSpace(r.Key),
			Namespace:   normalizeNamespace(ns),
			NameServers: normalizeServers(servers),
		})
	}
	return snaps
}

// parseNrptList parses the `<name>|<ns>|<csv-of-servers>` lines emitted by
// listRules (the older two-field `<ns>|<csv>` shape is still accepted, with
// an empty Name). Blank lines and malformed lines (no `|`) are skipped — we
// intentionally do NOT error on a single malformed row because a stray
// PowerShell warning written to the same stream would otherwise abort the
// whole reconcile.
func parseNrptList(out string) []nrptSnapshot {
	if strings.TrimSpace(out) == "" {
		return nil
	}
	var snaps []nrptSnapshot
	for _, raw := range strings.Split(out, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 3)
		if len(parts) < 2 {
			continue
		}
		var name, ns, csv string
		if len(parts) == 3 {
			name, ns, csv = strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]), parts[2]
		} else {
			ns, csv = strings.TrimSpace(parts[0]), parts[1]
		}
		if ns == "" {
			continue
		}
		var servers []string
		for _, s := range strings.Split(csv, ",") {
			s = strings.TrimSpace(s)
			if s != "" {
				servers = append(servers, s)
			}
		}
		snaps = append(snaps, nrptSnapshot{
			Name:        name,
			Namespace:   normalizeNamespace(ns),
			NameServers: normalizeServers(servers),
		})
	}
	return snaps
}

// addRule shells out the Add-DnsClientNrptRule cmdlet. The cmdlet wants
// a comma-separated list of single-quoted IPs; we build that ourselves
// to keep the wire format explicit and testable. -ErrorAction Stop
// converts any cmdlet error into a non-zero exit, which runPS surfaces
// as a Go error.
func (g *Guard) addRule(ctx context.Context, r config.NRPTRule) error {
	servers := make([]string, 0, len(r.NameServers))
	for _, s := range r.NameServers {
		servers = append(servers, "'"+psquote.Escape(s)+"'")
	}
	cmd := fmt.Sprintf(
		"Add-DnsClientNrptRule -Namespace '%s' -NameServers %s -ErrorAction Stop",
		psquote.Escape(r.Namespace),
		strings.Join(servers, ","))
	_, err := g.runPSFn(ctx, cmd)
	return err
}

// setRule rewrites the server list of an existing rule (by its Name) with
// Set-DnsClientNrptRule. Same quoting discipline as addRule.
func (g *Guard) setRule(ctx context.Context, name string, r config.NRPTRule) error {
	servers := make([]string, 0, len(r.NameServers))
	for _, s := range r.NameServers {
		servers = append(servers, "'"+psquote.Escape(s)+"'")
	}
	cmd := fmt.Sprintf(
		"Set-DnsClientNrptRule -Name '%s' -NameServers %s -ErrorAction Stop",
		psquote.Escape(name),
		strings.Join(servers, ","))
	_, err := g.runPSFn(ctx, cmd)
	return err
}

// indexByNamespace groups the existing rules by normalized namespace,
// preserving the order Get-DnsClientNrptRule listed them in (so a
// duplicated namespace is updated on its first rule deterministically).
func indexByNamespace(snaps []nrptSnapshot) map[string][]nrptSnapshot {
	out := make(map[string][]nrptSnapshot, len(snaps))
	for _, s := range snaps {
		k := namespaceKey(s.Namespace)
		out[k] = append(out[k], s)
	}
	return out
}

// namespaceKey lowercases the namespace: Windows NRPT is case-insensitive
// on it.
func namespaceKey(ns string) string {
	return strings.ToLower(normalizeNamespace(ns))
}

// sameServers reports whether two server lists are identical in content
// AND order. Order is the Windows resolver's real fallback order (a dead
// server ahead of a live one costs its timeout on every lookup), so a
// reordered list is drift, not equivalence.
func sameServers(a, b []string) bool {
	a = normalizeServers(a)
	b = normalizeServers(b)
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// normalizeNamespace trims whitespace. We do NOT auto-prepend a dot:
// "corp-y.example" (single host) and ".corp-y.example" (whole subtree) are
// distinct NRPT rules in Windows, and the user is responsible for
// choosing the right one in config.yaml.
func normalizeNamespace(s string) string {
	return strings.TrimSpace(s)
}

// normalizeServers trims each entry and drops empties. Order is
// preserved here (ruleKey sorts internally) so logs / Add commands show
// the user-supplied order.
func normalizeServers(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		out = append(out, s)
	}
	return out
}

// runPS is the production seam for runPSFn. Mirrors dnscleanup.runPS.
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
