package ui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"singbox-watchdog/internal/config"
)

// karingGuardState classifies the current TUN-guard situation for the
// active profile. The UI surfaces it on the Control tab so the user can
// tell at a glance whether the lifetime-bound Disable-NetAdapter is in
// effect right now.
//
// Decision tree:
//
//	  no proxy-self-tun client in active profile     → karingGuardNotApplicable
//	  qualifying client present, no lock file        → karingGuardInactive
//	  lock present, watchdog_pid == os.Getpid()      → karingGuardActive
//	  lock present, pid mismatch / parse error       → karingGuardStale
//
// Sidecar (scheduled task) registration is a separate axis and lives
// in the doctor check (checkKaringTunGuard, I.1). The UI indicator is
// about the current process: am I being guarded right now?
type karingGuardState int

const (
	karingGuardNotApplicable karingGuardState = iota
	karingGuardInactive
	karingGuardActive
	karingGuardStale
)

// karingGuardSnapshot is a frozen moment-in-time view of the guard state.
// All fields are best-effort; any read error collapses into karingGuardStale.
type karingGuardSnapshot struct {
	state        karingGuardState
	lockPath     string
	lockPid      int      // populated for Active/Stale
	selfPid      int      // os.Getpid() at detection time
	adapterNames []string // from lock-file (adapter_names array, fallback adapter_name)
	qualifying   []string // proxy-self-tun client names found in the active profile
	parseErr     error    // non-nil when lock-file could not be JSON-parsed
}

// Seams for tests. Keep narrow: just the IO that touches the OS.
var (
	karingGuardLockPathFn = defaultKaringGuardLockPath
	karingGuardSelfPidFn  = os.Getpid
	karingGuardReadFileFn = os.ReadFile
)

// defaultKaringGuardLockPath resolves to <exe-dir>/.karing-tun-guard.lock,
// matching the location bin\start.ps1 writes. Falls back to "" on error
// — caller treats empty path as "cannot probe", which collapses to
// karingGuardInactive when a qualifying client is in the profile.
func defaultKaringGuardLockPath() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Join(filepath.Dir(exe), ".karing-tun-guard.lock")
}

// detectKaringGuardState walks the active profile (or DefaultProfile if
// activeProfile is empty), collects proxy-self-tun client names, then
// probes the lock-file. Pure-ish — only the seams above touch the OS.
func detectKaringGuardState(cfg *config.Config, activeProfile string) karingGuardSnapshot {
	snap := karingGuardSnapshot{
		selfPid:  karingGuardSelfPidFn(),
		lockPath: karingGuardLockPathFn(),
	}
	if cfg == nil {
		return snap
	}
	profile := activeProfile
	if profile == "" {
		profile = cfg.DefaultProfile
	}
	if profile == "" {
		return snap
	}
	clients, ok := cfg.Profiles[profile]
	if !ok {
		return snap
	}
	for _, name := range clients {
		spec, ok := cfg.Clients[name]
		if !ok {
			continue
		}
		if config.IsProxySelfTunKind(spec.Kind) {
			snap.qualifying = append(snap.qualifying, name)
		}
	}
	if len(snap.qualifying) == 0 {
		return snap // NotApplicable
	}

	if snap.lockPath == "" {
		snap.state = karingGuardInactive
		return snap
	}
	data, err := karingGuardReadFileFn(snap.lockPath)
	if err != nil {
		if os.IsNotExist(err) {
			snap.state = karingGuardInactive
			return snap
		}
		// Some other read error (permissions, etc.). Treat as Stale so
		// the UI surfaces it instead of silently downgrading to Inactive.
		snap.state = karingGuardStale
		snap.parseErr = err
		return snap
	}

	var raw struct {
		WatchdogPid  int      `json:"watchdog_pid"`
		AdapterName  string   `json:"adapter_name"`
		AdapterNames []string `json:"adapter_names"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		snap.state = karingGuardStale
		snap.parseErr = err
		return snap
	}
	snap.lockPid = raw.WatchdogPid
	switch {
	case len(raw.AdapterNames) > 0:
		snap.adapterNames = append(snap.adapterNames, raw.AdapterNames...)
	case raw.AdapterName != "":
		snap.adapterNames = []string{raw.AdapterName}
	}
	if raw.WatchdogPid == snap.selfPid {
		snap.state = karingGuardActive
	} else {
		snap.state = karingGuardStale
	}
	return snap
}

// renderKaringGuardLine produces a styled, width-bounded one-liner for
// the Owner snapshot. Returns "" for NotApplicable (caller skips append).
func renderKaringGuardLine(snap karingGuardSnapshot, width int) string {
	body := karingGuardLineBody(snap)
	if body == "" {
		return ""
	}
	maxW := maxInt(16, width-4)
	switch snap.state {
	case karingGuardActive:
		return stStyleOK.Render(truncateTail(body, maxW))
	case karingGuardInactive, karingGuardStale:
		return lvlWarnStyle.Render(truncateTail(body, maxW))
	default:
		return ""
	}
}

// karingGuardLineBody formats the message text. Split out so tests can
// assert the raw text without going through lipgloss styling.
func karingGuardLineBody(snap karingGuardSnapshot) string {
	switch snap.state {
	case karingGuardActive:
		adapters := joinAdaptersForGuard(snap.adapterNames)
		return fmt.Sprintf("TUN guard: ACTIVE (wrapper pid=%d, %s)", snap.selfPid, adapters)
	case karingGuardInactive:
		clients := strings.Join(snap.qualifying, ", ")
		return fmt.Sprintf("TUN guard: INACTIVE — proxy-self-tun client(s) %s in profile; relaunch via .\\bin\\start.ps1", clients)
	case karingGuardStale:
		if snap.parseErr != nil {
			return fmt.Sprintf("TUN guard: STALE — lock unreadable: %s", snap.parseErr.Error())
		}
		return fmt.Sprintf("TUN guard: STALE — lock pid=%d does not match this process (pid=%d); sidecar should clean it up", snap.lockPid, snap.selfPid)
	default:
		return ""
	}
}

func joinAdaptersForGuard(adapters []string) string {
	if len(adapters) == 0 {
		return "no adapter recorded"
	}
	return strings.Join(adapters, ", ")
}
