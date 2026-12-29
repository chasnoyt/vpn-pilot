// Package recovery undoes OS mutations a crashed watchdog session never
// released (B26) and sweeps stale sing-box TUN state (B33). It runs in two
// contexts: the pre-start sweep inside runNormal (journal + stale lock) and
// the standalone `watchdog recover` subcommand (same plus the TUN sweep),
// which an ONSTART scheduled task can fire at boot.
//
// Every action is idempotent and state-checked: adapters are Enabled only
// if currently Disabled, routes removed only if present, and nothing runs
// while another watchdog process is alive (its guards own that state).
package recovery

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"singbox-watchdog/internal/boundedexec"
	"singbox-watchdog/internal/journal"
	"singbox-watchdog/internal/psquote"
	"singbox-watchdog/internal/singleton"
	"singbox-watchdog/internal/sysexe"
	"singbox-watchdog/internal/wintunguard"
)

// LogFn matches the guard packages' logging seam.
type LogFn func(level, msg string)

const (
	LevelInfo  = "info"
	LevelWarn  = "warn"
	LevelError = "error"
)

const logPrefix = "recovery"

// Action describes one recovery step for reports and --dry-run.
type Action struct {
	Kind   string // "enable-adapter" | "remove-lock" | "remove-routes" | "restart-device"
	Target string
	Done   bool   // false in dry-run or when skipped
	Note   string // human-readable outcome
}

// Report aggregates what a sweep did (or would do).
type Report struct {
	Actions []Action
}

// Recoverer holds the seams. Construct with New, then Run.
type Recoverer struct {
	log         LogFn
	journalPath string
	lockPath    string
	tunIface    string // sing-box TUN alias for the B33 sweep; "" disables it
	dryRun      bool

	// Seams for tests. Production wiring in New.
	psFn   func(ctx context.Context, command string) (string, error)
	pidsFn func(ctx context.Context, name string) ([]int, error)
}

// Options configures a sweep. Zero value = journal+lock sweep only.
type Options struct {
	JournalPath string
	LockPath    string
	TUNIface    string // non-empty enables the B33 stale-TUN sweep
	DryRun      bool
}

// New builds a Recoverer with production seams.
func New(log LogFn, opts Options) *Recoverer {
	if log == nil {
		log = func(string, string) {}
	}
	return &Recoverer{
		log:         log,
		journalPath: opts.JournalPath,
		lockPath:    opts.LockPath,
		tunIface:    strings.TrimSpace(opts.TUNIface),
		dryRun:      opts.DryRun,
		psFn:        runPS,
		pidsFn:      singleton.OtherInstancePIDs,
	}
}

// Run executes the sweep. It returns an error only for refuse-to-run
// conditions (live watchdog, journal unreadable); individual action
// failures are logged, recorded in the report and left in the journal for
// the next attempt.
func (r *Recoverer) Run(ctx context.Context) (Report, error) {
	var rep Report

	pids, err := r.pidsFn(ctx, "watchdog")
	if err != nil {
		return rep, fmt.Errorf("check for a running watchdog: %w", err)
	}
	if len(pids) > 0 {
		return rep, fmt.Errorf("a watchdog process is running (PID %v) — its guards own the adapter state; stop it first", pids)
	}

	rep.Actions = append(rep.Actions, r.sweepJournal(ctx)...)
	rep.Actions = append(rep.Actions, r.sweepStaleLock(ctx)...)
	if r.tunIface != "" {
		rep.Actions = append(rep.Actions, r.sweepStaleTUN(ctx)...)
	}
	return rep, nil
}

// sweepJournal re-enables adapters whose disable record has no matching
// enable. On success (or when the adapter is already gone/enabled) the
// neutralising record is appended so the journal converges; the file is
// truncated when nothing unmatched remains.
func (r *Recoverer) sweepJournal(ctx context.Context) []Action {
	var out []Action
	unmatched, err := journal.ReadUnmatched(r.journalPath)
	if err != nil {
		r.log(LevelWarn, fmt.Sprintf("%s: journal read failed: %v", logPrefix, err))
		return out
	}
	if len(unmatched) == 0 {
		return out
	}
	j := journal.New(r.journalPath)
	allResolved := true
	for _, rec := range unmatched {
		if rec.Op != journal.OpAdapterDisable {
			continue // future op kinds: leave for a newer binary
		}
		a := r.enableIfDisabled(ctx, rec.Key, "journal")
		out = append(out, a)
		if a.Done {
			if err := j.Append(journal.OpAdapterEnable, rec.Key, map[string]string{"by": "recovery"}); err != nil {
				r.log(LevelWarn, fmt.Sprintf("%s: journal append failed: %v", logPrefix, err))
			}
		} else if !r.dryRun {
			allResolved = false
		}
	}
	if allResolved && !r.dryRun {
		if err := j.Reset(); err != nil {
			r.log(LevelWarn, fmt.Sprintf("%s: journal reset failed: %v", logPrefix, err))
		}
	}
	return out
}

// sweepStaleLock handles the wintunguard/start.ps1 lock file. Run() already
// established no watchdog process is alive, so any lock present is stale:
// re-enable its adapters and remove it.
func (r *Recoverer) sweepStaleLock(ctx context.Context) []Action {
	var out []Action
	if r.lockPath == "" {
		return out
	}
	data, err := os.ReadFile(r.lockPath)
	if os.IsNotExist(err) {
		return out
	}
	if err != nil {
		r.log(LevelWarn, fmt.Sprintf("%s: lock read failed: %v", logPrefix, err))
		return out
	}
	var info wintunguard.LockInfo
	if err := json.Unmarshal(data, &info); err != nil {
		r.log(LevelWarn, fmt.Sprintf("%s: lock parse failed (%v) — removing unreadable lock", logPrefix, err))
	}
	names := info.AdapterNames
	if len(names) == 0 && strings.TrimSpace(info.AdapterName) != "" {
		names = []string{info.AdapterName} // schema-1 single-adapter form
	}
	resolved := true
	for _, name := range names {
		a := r.enableIfDisabled(ctx, name, "stale lock")
		out = append(out, a)
		resolved = resolved && a.Done
	}
	if r.dryRun {
		out = append(out, Action{Kind: "remove-lock", Target: r.lockPath, Done: false, Note: "dry-run"})
		return out
	}
	if !resolved {
		return out
	}
	if err := os.Remove(r.lockPath); err != nil {
		r.log(LevelWarn, fmt.Sprintf("%s: lock remove failed: %v", logPrefix, err))
		out = append(out, Action{Kind: "remove-lock", Target: r.lockPath, Done: false, Note: err.Error()})
	} else {
		out = append(out, Action{Kind: "remove-lock", Target: r.lockPath, Done: true, Note: "stale lock removed"})
	}
	return out
}

// sweepStaleTUN is the B33 sweep: a sing-box TUN adapter that is present
// but not Up after a crash keeps sticky routes that black-hole traffic.
// Remove its routes, then restart the device so the next sing-box start
// gets a clean Wintun.
func (r *Recoverer) sweepStaleTUN(ctx context.Context) []Action {
	var out []Action
	status, err := r.adapterStatus(ctx, r.tunIface)
	if err != nil || status == "Absent" {
		return out
	}
	if strings.EqualFold(status, "Up") {
		r.log(LevelInfo, fmt.Sprintf("%s: TUN %q is Up outside a watchdog session — leaving it alone", logPrefix, r.tunIface))
		return out
	}

	if r.dryRun {
		out = append(out,
			Action{Kind: "remove-routes", Target: r.tunIface, Done: false, Note: "dry-run (status " + status + ")"},
			Action{Kind: "restart-device", Target: r.tunIface, Done: false, Note: "dry-run"})
		return out
	}

	// Remove-NetRoute errors when no routes exist for the alias; that is the
	// expected happy case, so the error stream is intentionally discarded
	// after the state check above (B37 exception, documented).
	cmd := fmt.Sprintf(
		"Remove-NetRoute -InterfaceAlias '%s' -Confirm:$false -ErrorAction SilentlyContinue; 'done'",
		psquote.Escape(r.tunIface))
	if _, err := r.psFn(ctx, cmd); err != nil {
		out = append(out, Action{Kind: "remove-routes", Target: r.tunIface, Done: false, Note: err.Error()})
	} else {
		out = append(out, Action{Kind: "remove-routes", Target: r.tunIface, Done: true, Note: "sticky routes cleared (status was " + status + ")"})
	}

	restart := fmt.Sprintf(
		"$a = Get-NetAdapter -Name '%s' -IncludeHidden -ErrorAction Stop; "+
			"pnputil /restart-device $a.PnPDeviceID | Out-Null; 'done'",
		psquote.Escape(r.tunIface))
	if _, err := r.psFn(ctx, restart); err != nil {
		out = append(out, Action{Kind: "restart-device", Target: r.tunIface, Done: false, Note: err.Error()})
		r.log(LevelWarn, fmt.Sprintf("%s: restart-device %q failed: %v", logPrefix, r.tunIface, err))
	} else {
		out = append(out, Action{Kind: "restart-device", Target: r.tunIface, Done: true, Note: "device restarted"})
	}
	return out
}

// enableIfDisabled re-enables one adapter if (and only if) it is currently
// Disabled. A failed lookup does not establish that the adapter is gone.
func (r *Recoverer) enableIfDisabled(ctx context.Context, name, source string) Action {
	a := Action{Kind: "enable-adapter", Target: name}
	status, err := r.adapterStatus(ctx, name)
	if err != nil {
		a.Note = "Get-NetAdapter failed: " + err.Error()
		r.log(LevelWarn, fmt.Sprintf("%s: %s", logPrefix, a.Note))
		return a
	}
	if !strings.EqualFold(status, "Disabled") {
		a.Done = !r.dryRun
		a.Note = "already " + status + " (" + source + ")"
		return a
	}
	if r.dryRun {
		a.Note = "dry-run: would Enable-NetAdapter (" + source + ")"
		return a
	}
	cmd := fmt.Sprintf(
		"Enable-NetAdapter -Name '%s' -IncludeHidden -Confirm:$false -ErrorAction Stop; 'done'",
		psquote.Escape(name))
	if _, err := r.psFn(ctx, cmd); err != nil {
		a.Note = "Enable-NetAdapter failed: " + err.Error()
		r.log(LevelWarn, fmt.Sprintf("%s: %s", logPrefix, a.Note))
		return a
	}
	a.Done = true
	a.Note = "re-enabled (" + source + ")"
	r.log(LevelInfo, fmt.Sprintf("%s: adapter %q re-enabled (%s)", logPrefix, name, source))
	return a
}

func (r *Recoverer) adapterStatus(ctx context.Context, name string) (string, error) {
	cmd := fmt.Sprintf(
		"$a = @(Get-NetAdapter -IncludeHidden -ErrorAction Stop | Where-Object { $_.Name -eq '%s' }); "+
			"if ($a.Count -eq 0) { 'Absent' } else { ($a).Status }",
		psquote.Escape(name))
	out, err := r.psFn(ctx, cmd)
	if err != nil {
		return "", err
	}
	status := strings.TrimSpace(out)
	if status == "" {
		return "", fmt.Errorf("empty adapter status for %q", name)
	}
	return status, nil
}

// runPS mirrors the guard packages' PowerShell runner.
func runPS(ctx context.Context, command string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sysexe.Path("powershell"), "-NoProfile", "-NonInteractive", "-Command", command)
	out, err := boundedexec.CombinedOutput(ctx, cmd)
	if err != nil {
		return string(out), fmt.Errorf("powershell: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}
