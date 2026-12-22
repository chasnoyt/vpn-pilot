// Package dnscleanup scrubs stale DNS server entries from VPN underlay
// adapters that are currently Disconnected/Disabled. Such adapters often
// retain DNS servers from a previous active session (e.g. internal
// 192.0.2.53 DNS on OpenVPN TAP). Windows DNS resolver parallelizes
// queries across all visible DNS servers; an unreachable one stalls the
// whole resolver. Symptom: `Resolve-DnsName public-name` times out even
// though sing-box DNS is healthy.
//
// Lifecycle (mirrors internal/wintunguard):
//   - Acquire at watchdog startup: for each known underlay adapter that
//     is not Up and has DNS servers, snapshot the originals and Reset.
//     Lock file at <exe-dir>/.dns-cleanup.lock records the originals so
//     a future external tool could inspect or restore them.
//   - WatchRuntime: per-adapter goroutine that re-runs the same logic
//     when the adapter transitions Up→Down during the watchdog session
//     (typical: Cisco/OpenVPN disconnected mid-flight).
//   - Release on watchdog shutdown: delete the lock file. By design we
//     do NOT restore DNS — DNS on a Disconnected adapter is useless and
//     was the original problem; on next connect the VPN client will
//     write fresh DNS itself.
//
// Windows-only. The project is Windows-only since 2026-05-27.
package dnscleanup

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"singbox-watchdog/internal/admin"
	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/dnsprobe"
	"singbox-watchdog/internal/psquote"
	"singbox-watchdog/internal/sysexe"
	"singbox-watchdog/internal/winnet"
)

// dnsProbeTimeout bounds the wait for a UDP DNS reply in anyDNSReachable —
// same rationale as tunnelhealth's probeTimeout (working internal DNS
// answers in ~100ms; 2s is generous headroom).
const dnsProbeTimeout = 2 * time.Second

// LockInfo persists the original DNS server addresses we cleared. The
// schema is unique to this package (separate from wintunguard's lock).
type LockInfo struct {
	Schema       int    `json:"schema"`
	WatchdogPID  int    `json:"watchdog_pid"`
	WatchdogPath string `json:"watchdog_path"`
	StartedAt    string `json:"started_at"`
	// OriginalDNS maps adapter alias to the list of DNS server addresses
	// (IPv4 + IPv6 merged) that were configured on that adapter at the
	// moment we Reset it. Useful for diagnostics; we do not restore from
	// this on Release.
	OriginalDNS map[string][]string `json:"original_dns"`
}

// LogFn — same shape as wintunguard.LogFn.
type LogFn func(level, msg string)

const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

const (
	defaultLockName = ".dns-cleanup.lock"
	logPrefix       = "dns-cleanup"
)

// Cleaner holds runtime state. One per watchdog process. Methods are
// safe for concurrent use (WatchRuntime goroutines write originals from
// multiple adapters in parallel).
type Cleaner struct {
	log      LogFn
	lockPath string
	pid      int
	exePath  string

	mu       sync.Mutex          // guards original + ifIndex maps + startedAt
	original map[string][]string // alias → DNS list captured at first Reset
	ifIndex  map[string]int      // alias → ifIndex from Get-NetAdapter
	started  time.Time

	// runPSFn — seam for tests. Production binds to runPS.
	runPSFn func(ctx context.Context, command string) (string, error)
	// nativeReads answers queryAdapter / queryDNS without PowerShell (B159).
	// New sets it; tests clear it so their runPSFn stub sees the reads.
	nativeReads bool
	// elevatedFn — seam for tests. Production binds to admin.IsElevated.
	elevatedFn func() (bool, error)
	// probeFn is the DNS reachability probe. Production binds to nativeProbe:
	// a UDP:53 query pinned to the adapter under test (B112). Tests substitute
	// a closure that answers per-IP without touching the network.
	probeFn func(ctx context.Context, ip string, ifIndex int) bool

	// hijackOnce rate-limits the "probe channel is compromised" WARN to one
	// per session. See probeChannelHijacked.
	hijackOnce sync.Once
}

// nativeProbe sends the UDP:53 query out through the adapter whose DNS is being
// judged, pinning the interface instead of letting the routing table choose.
//
// The question this guard asks is "is THIS adapter's DNS still worth keeping" —
// so the probe has to leave through THIS adapter. Handing the packet to the
// routing table sent it into sing-box's TUN, where port 53 is hijacked and
// answered locally for every destination (B112): the gate below then read
// "reachable" unconditionally and stale DNS was never cleared.
func nativeProbe(ctx context.Context, ip string, ifIndex int) bool {
	ok, _ := dnsprobe.Query(ctx, ip, uint32(ifIndex), dnsProbeTimeout)
	return ok
}

// New constructs a Cleaner. lockPath defaults to <exe-dir>/.dns-cleanup.lock.
func New(log LogFn, lockPath string) *Cleaner {
	if log == nil {
		log = func(string, string) {}
	}
	exe, _ := os.Executable()
	if lockPath == "" && exe != "" {
		lockPath = filepath.Join(filepath.Dir(exe), defaultLockName)
	}
	return &Cleaner{
		log:         log,
		lockPath:    lockPath,
		pid:         os.Getpid(),
		exePath:     exe,
		original:    map[string][]string{},
		ifIndex:     map[string]int{},
		runPSFn:     runPS,
		nativeReads: true,
		elevatedFn:  admin.IsElevated,
		probeFn:     nativeProbe,
	}
}

// AdaptersForConfig returns the de-duplicated list of underlay adapter
// names that should be monitored for stale DNS. Picks every client with
// Type == "tunnel" and a non-empty Adapter field. No opt-out knob in v1.
func AdaptersForConfig(cfg *config.Config) []string {
	return AdaptersForConfigDebug(cfg, nil)
}

// AdaptersForConfigDebug is the loggable variant. When logFn != nil, it
// emits one info-line per client describing whether it was picked or
// skipped (with reason). Used by the runtime Acquire path so operators
// can tell at a glance which underlays are guarded.
func AdaptersForConfigDebug(cfg *config.Config, logFn LogFn) []string {
	if cfg == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for clientName, spec := range cfg.Clients {
		if spec.Type != config.TypeTunnel {
			if logFn != nil {
				logFn(LevelInfo, fmt.Sprintf("%s: skip client %q — type=%q (need %q)", logPrefix, clientName, spec.Type, config.TypeTunnel))
			}
			continue
		}
		name := strings.TrimSpace(spec.Adapter)
		if name == "" {
			if logFn != nil {
				logFn(LevelInfo, fmt.Sprintf("%s: skip client %q — empty adapter field", logPrefix, clientName))
			}
			continue
		}
		if seen[name] {
			if logFn != nil {
				logFn(LevelInfo, fmt.Sprintf("%s: skip client %q — adapter %q already enrolled", logPrefix, clientName, name))
			}
			continue
		}
		seen[name] = true
		out = append(out, name)
		if logFn != nil {
			logFn(LevelInfo, fmt.Sprintf("%s: enrolled client %q → adapter %q", logPrefix, clientName, name))
		}
	}
	return out
}

// Acquire iterates the given adapter aliases. For each:
//   - If not elevated → warn-log and abort the whole sweep (no PS calls).
//   - If adapter is not visible → info-log and skip.
//   - If adapter Status == Up → skip (its DNS is owned by the VPN client).
//   - If adapter has no DNS configured → skip (nothing to clean).
//   - Otherwise → snapshot DNS, store in original[alias], call
//     Set-DnsClientServerAddress -ResetServerAddresses for both v4 and v6.
//
// Per-adapter failures are logged and do not abort the sweep. Always
// best-effort — Acquire never returns an error that would block startup.
//
// Idempotent: calling Acquire again after Release re-runs the sweep.
func (c *Cleaner) Acquire(ctx context.Context, adapters []string) {
	c.mu.Lock()
	c.started = time.Now()
	c.mu.Unlock()

	if elevated, err := c.elevatedFn(); err == nil && !elevated {
		c.log(LevelWarn, fmt.Sprintf("%s: process is NOT elevated — DNS cleanup requires admin; skipping.", logPrefix))
		return
	}

	c.log(LevelInfo, fmt.Sprintf("%s: Acquire input adapters [%s]", logPrefix, strings.Join(adapters, ", ")))
	for _, raw := range adapters {
		alias := strings.TrimSpace(raw)
		if alias == "" {
			continue
		}
		c.processAdapterOnce(ctx, alias, "acquire")
	}
	c.writeLock()
}

// processAdapterOnce is the per-adapter snapshot+reset logic, reused by
// Acquire and the runtime watcher. The reason argument shows up in logs
// so the operator can tell startup-sweep from runtime-LinkDown.
//
// Decision tree (safer semantics introduced 2026-05-27 after stale-cleanup
// broke a working OpenVPN tunnel):
//  1. adapter not visible           → skip
//  2. adapter Status == Up          → skip (DNS owned by VPN client)
//  3. adapter has no DNS configured → skip
//  4. at least one DNS server answers a UDP RFC-1035 probe (~1s)
//     → skip — tunnel may be transient, DNS still works
//  5. otherwise → Reset DNS + registry clear (this is true zombie)
func (c *Cleaner) processAdapterOnce(ctx context.Context, alias, reason string) {
	status, idx, err := c.queryAdapter(ctx, alias)
	if err != nil {
		c.log(LevelInfo, fmt.Sprintf("%s [%s]: adapter %q not visible, skip (%v)", logPrefix, reason, alias, err))
		return
	}
	if strings.EqualFold(status, "Up") {
		c.log(LevelInfo, fmt.Sprintf("%s [%s]: adapter %q is Up — DNS owned by VPN client, skip", logPrefix, reason, alias))
		return
	}
	dns, err := c.queryDNS(ctx, idx)
	if err != nil {
		c.log(LevelWarn, fmt.Sprintf("%s [%s]: read DNS for %q failed: %v", logPrefix, reason, alias, err))
		return
	}
	if len(dns) == 0 {
		c.log(LevelInfo, fmt.Sprintf("%s [%s]: adapter %q has no DNS configured, nothing to clean", logPrefix, reason, alias))
		return
	}
	// Pre-condition: if at least one of the configured DNS servers answers a
	// UDP RFC-1035 probe (B13.3a — internal DNS is UDP-only, so the old TCP:53
	// check was the B16 mistake), leave it alone — the tunnel may be in a
	// transient state and we don't want to break a working one. Only confirmed
	// zombies (every DNS silent, canary silent too) get cleared.
	if v := c.dnsVerdict(ctx, idx, dns); v != dnsprobe.Unreachable {
		c.log(LevelInfo, fmt.Sprintf("%s [%s]: adapter %q has %d DNS, verdict=%s — skip clear", logPrefix, reason, alias, len(dns), v))
		return
	}
	if err := c.resetDNS(ctx, idx); err != nil {
		c.log(LevelWarn, fmt.Sprintf("%s [%s]: Reset DNS for %q failed: %v", logPrefix, reason, alias, err))
		return
	}
	c.mu.Lock()
	// Preserve the very first snapshot we ever saw — that's the "true"
	// pre-watchdog state. Subsequent LinkDown events may capture DNS
	// pushed by a brief intervening Up; we don't overwrite the first
	// observation.
	if _, ok := c.original[alias]; !ok {
		c.original[alias] = append([]string(nil), dns...)
	}
	c.ifIndex[alias] = idx
	c.mu.Unlock()
	c.log(LevelInfo, fmt.Sprintf("%s [%s]: adapter %q (Status=%s, ifIndex=%d) — cleared DNS %v", logPrefix, reason, alias, status, idx, dns))
}

// Release deletes the lock file. By user decision (2026-05-27): DNS is
// NOT restored — DNS on a Disconnected adapter is useless and was the
// original problem; on next VPN-connect the client writes fresh DNS.
// Safe to call multiple times.
func (c *Cleaner) Release() {
	c.mu.Lock()
	hadAny := len(c.original) > 0
	c.original = map[string][]string{}
	c.ifIndex = map[string]int{}
	c.mu.Unlock()

	if c.lockPath != "" {
		if err := os.Remove(c.lockPath); err != nil && !os.IsNotExist(err) {
			c.log(LevelWarn, fmt.Sprintf("%s: remove lock %q failed: %v", logPrefix, c.lockPath, err))
		} else if hadAny {
			c.log(LevelInfo, fmt.Sprintf("%s: release (lock removed; DNS left empty by design)", logPrefix))
		}
	}
}

// writeLock persists current state. Best-effort.
func (c *Cleaner) writeLock() {
	if c.lockPath == "" {
		return
	}
	c.mu.Lock()
	info := LockInfo{
		Schema:       1,
		WatchdogPID:  c.pid,
		WatchdogPath: c.exePath,
		StartedAt:    c.started.Format(time.RFC3339),
		OriginalDNS:  cloneDNSMap(c.original),
	}
	count := len(c.original)
	c.mu.Unlock()
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		c.log(LevelWarn, fmt.Sprintf("%s: marshal lock failed: %v", logPrefix, err))
		return
	}
	if err := os.WriteFile(c.lockPath, data, 0o600); err != nil {
		c.log(LevelWarn, fmt.Sprintf("%s: write lock %q failed: %v", logPrefix, c.lockPath, err))
		return
	}
	c.log(LevelInfo, fmt.Sprintf("%s: lock written %s (adapters_with_originals=%d)", logPrefix, c.lockPath, count))
}

func cloneDNSMap(m map[string][]string) map[string][]string {
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = append([]string(nil), v...)
	}
	return out
}

// ---- PowerShell shell-out -----------------------------------------

// queryAdapter returns Status string and ifIndex. Error means the
// adapter is not visible at all (Karing/Cisco not installed, alias
// renamed). Shape of the PS one-liner: "<Status>|<ifIndex>".
//
// Production answers both reads natively (nativeReads: iphlpapi + the TCP/IP
// registry, winnet.AdapterStateByAlias / InterfaceDNSServersByIndex) — they
// ran as two PowerShell children per adapter at every startup and LinkDown
// (B159). The PowerShell forms below remain for the tests' stubs.
func (c *Cleaner) queryAdapter(ctx context.Context, alias string) (string, int, error) {
	if c.nativeReads {
		st, err := winnet.AdapterStateByAlias(alias)
		if err != nil {
			return "", 0, err
		}
		return st.Status, st.IfIndex, nil
	}
	cmd := fmt.Sprintf(
		"$a=Get-NetAdapter -Name '%s' -IncludeHidden -ErrorAction Stop; \"$($a.Status)|$($a.ifIndex)\"",
		psquote.Escape(alias))
	out, err := c.runPSFn(ctx, cmd)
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

// queryDNS reads the union of IPv4 + IPv6 DNS servers configured on
// the given ifIndex. An empty slice (not error) is the "no DNS" case.
func (c *Cleaner) queryDNS(ctx context.Context, ifIndex int) ([]string, error) {
	if c.nativeReads {
		return winnet.InterfaceDNSServersByIndex(ifIndex)
	}
	cmd := fmt.Sprintf(
		"@((Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses) + "+
			"@((Get-DnsClientServerAddress -InterfaceIndex %d -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses) -join ','",
		ifIndex, ifIndex)
	out, err := c.runPSFn(ctx, cmd)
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

// resetDNS clears DNS server addresses on the given interface. Two
// independent operations are needed because Windows stores DNS in two
// separate registry slots:
//
//  1. `NameServer` — static DNS set explicitly (e.g. by GUI / cmdlet).
//     `Set-DnsClientServerAddress -ResetServerAddresses` clears this.
//
//  2. `DhcpNameServer` — DNS pushed by DHCP at last lease (e.g. by an
//     OpenVPN/Cisco DHCP-style push). The Set-DnsClientServerAddress
//     cmdlet does NOT touch this — the user has to delete the registry
//     value directly. Without this step, "stale DNS on disconnected
//     adapter" persists across all our Reset attempts because Windows
//     resolver keeps reading from DhcpNameServer.
//
// We finish with Clear-DnsClientCache so Windows immediately stops
// using cached responses that were resolved via the now-removed DNS.
func (c *Cleaner) resetDNS(ctx context.Context, ifIndex int) error {
	cmd1 := fmt.Sprintf(
		"Set-DnsClientServerAddress -InterfaceIndex %d -ResetServerAddresses -ErrorAction Stop",
		ifIndex)
	if _, err := c.runPSFn(ctx, cmd1); err != nil {
		return fmt.Errorf("static reset: %w", err)
	}
	// Locate the interface GUID and blank registry DNS slots for BOTH
	// address families in one PS one-liner. Windows stores DNS in two
	// separate registry hives:
	//   HKLM\...\Tcpip\Parameters\Interfaces\<GUID>   — IPv4
	//   HKLM\...\Tcpip6\Parameters\Interfaces\<GUID>  — IPv6
	// Without the IPv6 path, Windows keeps regenerating site-local
	// fallback DNS (fec0:0:0:ffff::1-3) on every cycle, which still
	// stalls the resolver. SilentlyContinue on writes — the path may
	// not exist if the adapter is purely transient.
	cmd2 := fmt.Sprintf(
		"$g=(Get-NetAdapter -InterfaceIndex %d -IncludeHidden -ErrorAction Stop).InterfaceGuid; "+
			"foreach($svc in 'Tcpip','Tcpip6'){"+
			"  $p='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\'+$svc+'\\Parameters\\Interfaces\\'+$g; "+
			"  if(Test-Path $p){"+
			"    Set-ItemProperty -Path $p -Name 'NameServer' -Value '' -ErrorAction SilentlyContinue; "+
			"    Set-ItemProperty -Path $p -Name 'DhcpNameServer' -Value '' -ErrorAction SilentlyContinue"+
			"  }"+
			"}", ifIndex)
	if _, err := c.runPSFn(ctx, cmd2); err != nil {
		return fmt.Errorf("registry clear: %w", err)
	}
	// Flush resolver cache so Windows immediately stops using entries
	// it resolved via the just-removed DNS. Best-effort; never fail
	// the whole reset on a flush failure.
	_, _ = c.runPSFn(ctx, "Clear-DnsClientCache -ErrorAction SilentlyContinue")
	// NOTE: we no longer touch ms_tcpip6 binding here. Earlier versions
	// disabled IPv6 binding to suppress Windows-generated fec0::1-3
	// fallback DNS, but this had the side effect of breaking OpenVPN
	// IPv6-push at reconnect time. Acceptable trade-off: leave the
	// fec0::1-3 fallback in place (it's link-local IPv6 and most
	// configs don't query it because IPv4 has higher priority).
	return nil
}

// dnsVerdict tests whether any of the listed PRIVATE (RFC 1918)
// DNS server addresses answer a UDP RFC-1035 query within a short
// timeout. Public DNS in the list are skipped — they reach via any
// interface (Wi-Fi), not only via the adapter under test, so they cause
// false positives.
//
// Returns Reachable if at least one private DNS answered AND the canary
// stayed silent. If the list has no private targets at all (e.g. only
// 8.8.8.8/1.1.1.1/77.88.8.8), or the probe channel is hijacked (B112),
// the answer is Indeterminate — cannot prove zombie, so do not act.
func (c *Cleaner) dnsVerdict(ctx context.Context, ifIndex int, dnsAddrs []string) dnsprobe.Verdict {
	hadPrivate := false
	for _, ip := range dnsAddrs {
		ip = strings.TrimSpace(ip)
		if ip == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(ip), "fec0:") {
			continue
		}
		if !isPrivateIPv4(ip) {
			continue
		}
		hadPrivate = true
		// UDP RFC-1035 probe shared with tunnelhealth (B13.3a). The old
		// TCP:53 probe here repeated the B16 mistake: internal DNS
		// listens on UDP only, so a healthy server answered TCP with an
		// instant RST and read as unreachable.
		if c.probeFn(ctx, ip, ifIndex) {
			if c.probeChannelHijacked(ctx, ifIndex) {
				return dnsprobe.Indeterminate
			}
			return dnsprobe.Reachable
		}
	}
	if !hadPrivate {
		return dnsprobe.Indeterminate
	}
	// Every private target stayed silent. No canary check needed: a hijacker
	// would have answered.
	return dnsprobe.Unreachable
}

// probeChannelHijacked validates a positive probe result by asking an address
// that cannot host a DNS server whether it has one. See internal/dnsprobe.
//
// With a pinned probe this should never fire; it stays as a tripwire so that a
// lost pin surfaces as a warning instead of a silently green guard.
//
// The WARN fires once per session: the check runs on every positive probe, and
// a per-event warning would drown the log it is meant to make legible.
func (c *Cleaner) probeChannelHijacked(ctx context.Context, ifIndex int) bool {
	if !c.probeFn(ctx, dnsprobe.CanaryIP, ifIndex) {
		return false
	}
	c.hijackOnce.Do(func() {
		c.log(LevelWarn, fmt.Sprintf(
			"%s: canary %s answered a DNS query — UDP:53 is being intercepted for every destination "+
				"(sing-box's TUN hijacks port 53), so DNS reachability cannot be measured from this host. "+
				"Stale-DNS cleanup is SUSPENDED: a dead adapter's DNS is indistinguishable from a live one's.",
			logPrefix, dnsprobe.CanaryIP))
	})
	return true
}

// isPrivateIPv4 — RFC 1918 + 169.254.0.0/16 link-local.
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

// runPS executes a one-liner. Production seam for runPSFn.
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
