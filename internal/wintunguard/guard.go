// Package wintunguard holds conflicting Wintun/TUN network adapters in
// Disabled state for the lifetime of the watchdog process so they cannot
// fight sing-box for the default route / DNS.
//
// Historical note: this package was originally `internal/karingtunguard`
// and was concerned only with Karing's own TUN adapter. The concept was
// generalized 2026-05-27 — see docs/dev/PLAN.WINTUN-CONFLICT-GUARD.md.
//
// What "conflicting" means in practice:
//
//   - Karing's own TUN adapter ("Karing TUN Network Adapter") — Karing
//     ignores its own UI "TUN off" flag on every reconnect, so this is
//     the canonical case and is enabled whenever a `kind:karing` client
//     is in the active profile.
//   - Any other Wintun-shaped adapter the user explicitly names in
//     `supervisor.tun_guard.extra_adapters` in config.yaml. Typical
//     candidates: residual Yggdrasil Network adapter, an old v2rayN/
//     Hiddify/Throne/Happ TUN the user never used after install, etc.
//
// What "guard" means: at watchdog startup we run `Disable-NetAdapter`
// (via PowerShell shell-out — Go stdlib has no equivalent cmdlet).
// Adapters that were already Disabled are noted but NOT touched on
// release — we never enable an adapter the user already had off. On
// graceful watchdog shutdown the previously-up adapters are re-enabled.
// Layer 2 safety-net (Windows scheduled task) handles ungraceful exits
// — see bin/scripts/karing-guard-tick.ps1.
//
// Windows-only. The project is Windows-only since 2026-05-27.
package wintunguard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"singbox-watchdog/internal/admin"
	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/ipnotify"
	"singbox-watchdog/internal/journal"
	"singbox-watchdog/internal/process"
	"singbox-watchdog/internal/psquote"
	"singbox-watchdog/internal/sysexe"
	"singbox-watchdog/internal/winnet"
)

// LockInfo is the payload written to <exe-dir>/.karing-tun-guard.lock.
// Schema and field names are deliberately preserved from the original
// `karingtunguard` design so the existing safety-net PS-script
// (bin/scripts/karing-guard-tick.ps1) reads the new file unchanged.
// We do NOT rename the lock file when generalizing the concept —
// changing the path would break Layer 2 deployed by older users.
type LockInfo struct {
	Schema       int      `json:"schema"`
	WatchdogPID  int      `json:"watchdog_pid"`
	WatchdogPath string   `json:"watchdog_path"`
	StartedAt    string   `json:"started_at"`
	AdapterName  string   `json:"adapter_name"`
	AdapterNames []string `json:"adapter_names"`
	WrapperPID   int      `json:"wrapper_pid"`
}

// LogFn is a minimal logging seam. We do not depend on internal/logger
// directly to keep this package leaf-level (trivially testable).
type LogFn func(level, msg string)

// Levels accepted by LogFn.
const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

// Default lock-file name. Kept as ".karing-tun-guard.lock" for backward
// compatibility with bin/scripts/karing-guard-tick.ps1.
const defaultLockName = ".karing-tun-guard.lock"

// DefaultLockPath returns <exe-dir>/.karing-tun-guard.lock — the path New
// resolves when given an empty lockPath. Exported for the recovery sweep
// (B26), which must inspect the same file from outside a Guard.
func DefaultLockPath() string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(exe), defaultLockName)
}

// Default log prefix in messages.
const logPrefix = "wintun-guard"

// defaultWatchInterval is how often WatchRuntime re-checks that guarded
// adapters are still Disabled. Matches proxyguard's cadence — Karing turns
// its own TUN back on roughly every few minutes on reconnect. Since B83 this
// is the FALLBACK cadence (kernel events are the primary trigger).
const defaultWatchInterval = 30 * time.Second

// B83 event-mode tuning. Hysteresis absorbs the MIB-event burst Karing
// produces while flipping its TUN through several states; the cooldown
// bounds re-Disable churn if something fights back; the safety interval is
// the defense-in-depth reconcile (and LUID re-resolve) cadence.
const (
	defaultEnabledHysteresis    = 2 * time.Second
	defaultMinReDisableInterval = 5 * time.Second
	defaultFallbackPollInterval = 60 * time.Second
)

// Guard holds runtime state of an in-process Wintun conflict guard
// session. One Guard per watchdog process. Methods are not safe for
// concurrent calls — wire them from a single supervisor goroutine.
type Guard struct {
	log      LogFn
	lockPath string
	pid      int
	exePath  string

	// transitioned holds adapters that were up at Acquire time and
	// switched to Disabled. Only these are re-enabled in Release.
	transitioned []string
	startedAt    time.Time

	// psFn is the PowerShell-shell-out seam (overridable in tests). It is
	// a per-Guard field rather than a package global so concurrent guards /
	// parallel tests don't race on it.
	psFn func(ctx context.Context, command string) (string, error)
	// watchInterval is the WatchRuntime poll cadence; tests shorten it.
	watchInterval time.Duration
	// journal records disable/enable pairs for crash recovery (B26).
	// Nil-safe: nil journal means no persistence.
	journal *journal.Journal
	// elevatedFn is the admin.IsElevated seam; tests pin it so Acquire is
	// exercisable on a non-elevated test shell.
	elevatedFn func() (bool, error)

	// B83 — event-driven re-Disable seams. All per-Guard (not package
	// globals) for test isolation; production defaults set in New().
	//
	// subscribeFn taps the process-wide raw MIB notification firehose;
	// erroring (polling source, non-Windows) falls back to pollLoop.
	subscribeFn func(ctx context.Context) (<-chan ipnotify.Event, error)
	// luidLookupFn resolves an adapter alias to its kernel LUID for event
	// filtering. ok=false → resolution deferred to the next safety tick
	// (the adapter may not exist yet, or was just re-created with a new
	// LUID after a pnputil restart).
	luidLookupFn func(name string) (luid uint64, ok bool)
	// enabledHysteresis delays the status re-check after an event burst —
	// Karing flips its TUN through several MIB states in quick succession.
	enabledHysteresis time.Duration
	// minReDisableInterval is the per-adapter cooldown between re-Disables.
	minReDisableInterval time.Duration
	// fallbackPollInterval is the event-mode safety-net reconcile cadence
	// (also re-resolves missing LUIDs).
	fallbackPollInterval time.Duration
}

// SetJournal wires the crash-recovery journal (B26). Call before Acquire.
func (g *Guard) SetJournal(j *journal.Journal) {
	g.journal = j
}

// New builds a Guard. lockPath defaults to <exe-dir>/.karing-tun-guard.lock
// when empty (matching the historical bin/start.ps1 location).
func New(log LogFn, lockPath string) *Guard {
	if log == nil {
		log = func(string, string) {}
	}
	exe, _ := os.Executable()
	if lockPath == "" && exe != "" {
		lockPath = filepath.Join(filepath.Dir(exe), defaultLockName)
	}
	return &Guard{
		log:                  log,
		lockPath:             lockPath,
		pid:                  os.Getpid(),
		exePath:              exe,
		psFn:                 runPS,
		watchInterval:        defaultWatchInterval,
		subscribeFn:          process.SubscribeRawAdapterEvents,
		luidLookupFn:         luidForAlias,
		enabledHysteresis:    defaultEnabledHysteresis,
		minReDisableInterval: defaultMinReDisableInterval,
		fallbackPollInterval: defaultFallbackPollInterval,
	}
}

// luidForAlias resolves an adapter alias to its kernel LUID via the native
// interface table (no PowerShell on the event hot path).
func luidForAlias(name string) (uint64, bool) {
	rows, err := winnet.IfTable2()
	if err != nil {
		return 0, false
	}
	for _, r := range rows {
		if strings.EqualFold(strings.TrimSpace(r.Alias), strings.TrimSpace(name)) {
			return r.Luid, true
		}
	}
	return 0, false
}

// AdaptersForProfile returns the de-duplicated set of TUN/Wintun adapter
// names to guard for the given active profile. Layered:
//
//  1. Hardcoded defaults for proxy-self-tun clients in the profile.
//     Currently only kind:karing → "Karing TUN Network Adapter".
//     (v2rayN/Hiddify/Throne/Happ defaults intentionally left empty — names
//     are version-specific and best provided by the user.)
//  2. User-supplied extras from `supervisor.tun_guard.extra_adapters` —
//     applied unconditionally (no need for a matching client in profile).
//
// Returns nil/empty when nothing needs guarding — caller can skip Acquire.
func AdaptersForProfile(cfg *config.Config, activeProfile string) []string {
	if cfg == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		name = strings.TrimSpace(name)
		if name == "" || seen[name] {
			return
		}
		seen[name] = true
		out = append(out, name)
	}

	// Layer 1 — proxy-self-tun client defaults.
	profile := activeProfile
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	if profile != "" {
		if clients, ok := cfg.Profiles[profile]; ok {
			for _, name := range clients {
				spec, ok := cfg.Clients[name]
				if !ok || !config.IsProxySelfTunKind(spec.Kind) {
					continue
				}
				if config.NormalizeKind(spec.Kind) == config.KindKaring {
					add("Karing TUN Network Adapter")
				}
				// Other proxy-self-tun kinds (v2rayN/Hiddify/Throne/Happ):
				// no hardcoded adapter name — version-specific, expect
				// user to list it via tun_guard.extra_adapters.
			}
		}
	}

	// Layer 2 — user-supplied extras (unconditional).
	for _, name := range cfg.Supervisor.TUNGuard.ExtraAdapters {
		add(name)
	}
	return out
}

// Acquire transitions the listed adapters from Up to Disabled and writes
// the lock-file. Adapters not visible / already Disabled / failing are
// logged and skipped. Returns no error — never blocks watchdog startup.
func (g *Guard) Acquire(ctx context.Context, adapters []string) {
	g.startedAt = time.Now()
	isElevated := g.elevatedFn
	if isElevated == nil {
		isElevated = admin.IsElevated
	}
	if elevated, err := isElevated(); err == nil && !elevated {
		g.log(LevelWarn, fmt.Sprintf("%s: process is NOT elevated — guard requires admin; skipping. Launch via .\\bin\\start.ps1 or from an elevated PowerShell.", logPrefix))
		return
	}
	for _, raw := range adapters {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		status, err := g.adapterStatus(ctx, name)
		if err != nil {
			g.log(LevelInfo, fmt.Sprintf("%s: adapter %q not visible, skip (%v)", logPrefix, name, err))
			continue
		}
		if strings.EqualFold(status, "Disabled") {
			g.log(LevelInfo, fmt.Sprintf("%s: adapter %q already Disabled — will NOT re-enable on release", logPrefix, name))
			continue
		}
		if err := g.disableAdapter(ctx, name); err != nil {
			g.log(LevelWarn, fmt.Sprintf("%s: Disable-NetAdapter %q failed: %v", logPrefix, name, err))
			continue
		}
		g.transitioned = append(g.transitioned, name)
		if err := g.journal.Append(journal.OpAdapterDisable, name, map[string]string{"by": "wintunguard"}); err != nil {
			g.log(LevelWarn, fmt.Sprintf("%s: journal append failed: %v", logPrefix, err))
		}
		g.log(LevelInfo, fmt.Sprintf("%s: adapter %q Disabled (was %s)", logPrefix, name, status))
	}
	g.writeLock()
}

// WatchRuntime re-Disables guarded adapters that get switched back on during
// the session. Karing turns its own TUN adapter back on on every reconnect
// (see package doc), so a one-shot Acquire is not enough — without this, the
// conflict the guard exists to prevent silently returns mid-session.
//
// B83: the primary path consumes raw kernel MIB notifications
// (process.SubscribeRawAdapterEvents) filtered per-LUID, with a short
// hysteresis before the status re-check and a per-adapter cooldown between
// re-Disables — re-Disable latency drops from 0–30s (polling) to ~2s. A 60s
// safety-net ticker reconciles regardless (and re-resolves LUIDs after the
// adapter is re-created, e.g. by a pnputil restart). When the raw firehose
// is unavailable (polling source forced, non-Windows) the legacy 30s
// pollLoop runs instead.
//
// It watches only the adapters Acquire actually transitioned (Up -> Disabled);
// an adapter the user already had Disabled is never touched. The watched set
// is snapshotted up front so this never races Release (which nils
// g.transitioned on shutdown) — WatchRuntime only ever re-Disables, never
// grows the set. Must run in its own goroutine and exits on ctx cancellation.
func (g *Guard) WatchRuntime(ctx context.Context) {
	watch := append([]string(nil), g.transitioned...)
	if len(watch) == 0 {
		return // nothing was held down (or not elevated at Acquire) — no-op
	}
	if g.subscribeFn != nil {
		if events, err := g.subscribeFn(ctx); err == nil {
			g.log(LevelInfo, fmt.Sprintf("%s: event-driven mode (ipnotify), watching %d adapter(s)", logPrefix, len(watch)))
			g.eventLoop(ctx, watch, events)
			return
		} else {
			g.log(LevelInfo, fmt.Sprintf("%s: ipnotify subscribe failed: %v — falling back to %s polling", logPrefix, err, g.pollInterval()))
		}
	}
	g.pollLoop(ctx, watch)
}

func (g *Guard) pollInterval() time.Duration {
	if g.watchInterval > 0 {
		return g.watchInterval
	}
	return defaultWatchInterval
}

// pollLoop is the legacy 30s polling body — the fallback when the kernel
// event source is unavailable.
func (g *Guard) pollLoop(ctx context.Context, watch []string) {
	ticker := time.NewTicker(g.pollInterval())
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			for _, name := range watch {
				g.reconcileAdapter(ctx, name)
			}
		}
	}
}

// reconcileAdapter re-Disables one adapter iff it is currently visible and
// not Disabled. Shared by the poll loop, the event path and the safety tick.
// acted is true only when a Disable was actually issued.
func (g *Guard) reconcileAdapter(ctx context.Context, name string) (acted bool) {
	status, err := g.adapterStatus(ctx, name)
	if err != nil {
		return false // not visible right now — try next round
	}
	if strings.EqualFold(status, "Disabled") {
		return false // still held down — good
	}
	if err := g.disableAdapter(ctx, name); err != nil {
		g.log(LevelWarn, fmt.Sprintf("%s: re-Disable %q failed: %v", logPrefix, name, err))
		return false
	}
	g.log(LevelWarn, fmt.Sprintf("%s: adapter %q was re-enabled mid-session (status=%s) — re-Disabled", logPrefix, name, status))
	return true
}

// eventLoop is the B83 event-driven variant. Per watched adapter it keeps a
// hysteresis timer (armed by matching MIB events, cancelled by delete
// events); when the timer fires it re-checks status and re-Disables, bounded
// by a per-adapter cooldown. LUIDs are resolved lazily and re-resolved on
// every safety tick — adapter re-creation changes the LUID.
func (g *Guard) eventLoop(ctx context.Context, watch []string, events <-chan ipnotify.Event) {
	luidToName := map[uint64]string{}
	resolve := func() {
		if g.luidLookupFn == nil {
			return
		}
		for luid, name := range luidToName {
			if !containsFold(watch, name) {
				delete(luidToName, luid)
			}
		}
		known := map[string]bool{}
		for _, name := range luidToName {
			known[name] = true
		}
		for _, name := range watch {
			if known[name] {
				continue
			}
			if luid, ok := g.luidLookupFn(name); ok {
				luidToName[luid] = name
			}
		}
	}
	resolve()

	confirm := make(chan string, len(watch)+4)
	pending := make(map[string]*time.Timer, len(watch))
	defer func() {
		for _, t := range pending {
			t.Stop()
		}
	}()
	lastReDisable := map[string]time.Time{}

	safety := time.NewTicker(g.fallbackPollInterval)
	defer safety.Stop()

	for {
		select {
		case <-ctx.Done():
			return

		case ev, ok := <-events:
			if !ok {
				// Source closed under us (Close on swap) — degrade to polling.
				g.log(LevelInfo, fmt.Sprintf("%s: event stream closed — falling back to %s polling", logPrefix, g.pollInterval()))
				g.pollLoop(ctx, watch)
				return
			}
			name, watched := luidToName[ev.LUID]
			if !watched {
				continue
			}
			switch ev.NotificationType {
			case ipnotify.MibDeleteInstance:
				if t, ok := pending[name]; ok {
					t.Stop()
					delete(pending, name)
				}
			case ipnotify.MibAddInstance, ipnotify.MibParameterNotification, ipnotify.MibInitialNotification:
				if t, ok := pending[name]; ok {
					t.Reset(g.enabledHysteresis)
					continue
				}
				g.log(LevelInfo, fmt.Sprintf("%s: adapter %q changed state (event) — confirming after %s", logPrefix, name, g.enabledHysteresis))
				n := name
				pending[name] = time.AfterFunc(g.enabledHysteresis, func() {
					select {
					case confirm <- n:
					default: // confirm queue full — safety tick covers it
					}
				})
			}

		case name := <-confirm:
			if t, ok := pending[name]; ok {
				t.Stop()
				delete(pending, name)
			}
			if last, ok := lastReDisable[name]; ok {
				if since := time.Since(last); since < g.minReDisableInterval {
					g.log(LevelInfo, fmt.Sprintf("%s: cooldown active for %q (%s since last re-Disable) — skipping", logPrefix, name, since.Round(time.Millisecond)))
					continue
				}
			}
			if g.reconcileAdapter(ctx, name) {
				lastReDisable[name] = time.Now()
			}

		case <-safety.C:
			resolve()
			for _, name := range watch {
				g.reconcileAdapter(ctx, name)
			}
		}
	}
}

func containsFold(list []string, name string) bool {
	for _, v := range list {
		if strings.EqualFold(v, name) {
			return true
		}
	}
	return false
}

// Retarget moves a running guard to a new adapter set (B147: the set follows
// the active profile, not the startup one). Adapters this guard disabled that
// the new set no longer names are re-enabled — they belong to a client that
// left the active profile, the same rule arbitration applies to the adapters
// it disabled. Wanted adapters the guard does not hold yet go through Acquire.
// An adapter the user had Disabled before the session was never held and is
// never enabled here.
//
// The caller must stop WatchRuntime first and start it again afterwards:
// WatchRuntime snapshots the held set when it starts.
func (g *Guard) Retarget(ctx context.Context, adapters []string) {
	var keep []string
	released := false
	for _, name := range g.transitioned {
		if containsFold(adapters, name) {
			keep = append(keep, name)
			continue
		}
		released = true
		if err := g.enableAdapter(ctx, name); err != nil {
			g.log(LevelWarn, fmt.Sprintf("%s: Enable-NetAdapter %q failed after it left the active profile: %v — recover manually: Enable-NetAdapter -Name %q -IncludeHidden -Confirm:$false", logPrefix, name, err, name))
			continue
		}
		if err := g.journal.Append(journal.OpAdapterEnable, name, nil); err != nil {
			g.log(LevelWarn, fmt.Sprintf("%s: journal append failed: %v", logPrefix, err))
		}
		g.log(LevelInfo, fmt.Sprintf("%s: adapter %q re-enabled — no client in the active profile needs it held down", logPrefix, name))
	}
	g.transitioned = keep
	var add []string
	for _, name := range adapters {
		if !containsFold(g.transitioned, name) {
			add = append(add, name)
		}
	}
	if len(add) > 0 {
		g.Acquire(ctx, add) // appends to transitioned and rewrites the lock
	} else if released {
		g.writeLock()
	}
}

// Release re-enables previously transitioned adapters and removes the
// lock-file. Safe to call multiple times. Uses its own short context.
func (g *Guard) Release() {
	if len(g.transitioned) == 0 && g.lockPath == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, name := range g.transitioned {
		if err := g.enableAdapter(ctx, name); err != nil {
			g.log(LevelWarn, fmt.Sprintf("%s: Enable-NetAdapter %q failed: %v — recover manually: Enable-NetAdapter -Name %q -IncludeHidden -Confirm:$false", logPrefix, name, err, name))
			continue
		}
		if err := g.journal.Append(journal.OpAdapterEnable, name, nil); err != nil {
			g.log(LevelWarn, fmt.Sprintf("%s: journal append failed: %v", logPrefix, err))
		}
		g.log(LevelInfo, fmt.Sprintf("%s: adapter %q re-enabled", logPrefix, name))
	}
	g.transitioned = nil
	if g.lockPath != "" {
		if err := os.Remove(g.lockPath); err != nil && !os.IsNotExist(err) {
			g.log(LevelWarn, fmt.Sprintf("%s: remove lock %q failed: %v", logPrefix, g.lockPath, err))
		}
	}
}

func (g *Guard) writeLock() {
	if g.lockPath == "" {
		return
	}
	info := LockInfo{
		Schema:       1,
		WatchdogPID:  g.pid,
		WatchdogPath: g.exePath,
		StartedAt:    g.startedAt.Format(time.RFC3339),
		AdapterNames: append([]string(nil), g.transitioned...),
		WrapperPID:   g.pid,
	}
	if len(g.transitioned) > 0 {
		info.AdapterName = g.transitioned[0]
	}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		g.log(LevelWarn, fmt.Sprintf("%s: marshal lock failed: %v", logPrefix, err))
		return
	}
	if err := os.WriteFile(g.lockPath, data, 0o600); err != nil {
		g.log(LevelWarn, fmt.Sprintf("%s: write lock %q failed: %v", logPrefix, g.lockPath, err))
		return
	}
	g.log(LevelInfo, fmt.Sprintf("%s: lock written %s (adapters=%d)", logPrefix, g.lockPath, len(g.transitioned)))
}

// ---- PowerShell shell-out helpers ---------------------------------

func (g *Guard) adapterStatus(ctx context.Context, name string) (string, error) {
	out, err := g.psFn(ctx, fmt.Sprintf(
		"(Get-NetAdapter -Name '%s' -IncludeHidden -ErrorAction Stop).Status",
		psquote.Escape(name)))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

func (g *Guard) disableAdapter(ctx context.Context, name string) error {
	_, err := g.psFn(ctx, fmt.Sprintf(
		"Disable-NetAdapter -Name '%s' -IncludeHidden -Confirm:$false -ErrorAction Stop",
		psquote.Escape(name)))
	return err
}

func (g *Guard) enableAdapter(ctx context.Context, name string) error {
	_, err := g.psFn(ctx, fmt.Sprintf(
		"Enable-NetAdapter -Name '%s' -IncludeHidden -Confirm:$false -ErrorAction Stop",
		psquote.Escape(name)))
	return err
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
