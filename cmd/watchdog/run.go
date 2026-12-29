package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/sync/errgroup"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/admin"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/configset"
	"singbox-watchdog/internal/dnscleanup"
	"singbox-watchdog/internal/doctor"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/hostpin"
	"singbox-watchdog/internal/i18n"
	"singbox-watchdog/internal/journal"
	"singbox-watchdog/internal/killswitch"
	"singbox-watchdog/internal/leakwatch"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/nrptguard"
	"singbox-watchdog/internal/orchestrator"
	"singbox-watchdog/internal/process"
	"singbox-watchdog/internal/proxyguard"
	"singbox-watchdog/internal/proxyhealth"
	"singbox-watchdog/internal/recovery"
	"singbox-watchdog/internal/sbgen"
	"singbox-watchdog/internal/singleton"
	"singbox-watchdog/internal/svctrust"
	"singbox-watchdog/internal/sysexe"
	"singbox-watchdog/internal/tunnelhealth"
	"singbox-watchdog/internal/ui"
	"singbox-watchdog/internal/wintunguard"
	"singbox-watchdog/internal/wizard"
)

// runCmd is the default subcommand: load config, run pre-flight doctor, start
// the orchestrator + TUI (or headless drain). Preserves the flag surface of
// the old top-level main for backwards compatibility (no subcommand = run).
func runCmd(args []string) error {
	fset := flag.NewFlagSet("run", flag.ContinueOnError)
	fset.SetOutput(os.Stdout)
	fset.Usage = func() {
		fmt.Fprint(os.Stdout, usage)
		fmt.Fprintln(os.Stdout, "flags:")
		fset.PrintDefaults()
	}
	cfgPath := fset.String("config", "./config.yaml", "path to config YAML")
	headless := fset.Bool("headless", false, "run without TUI (stdout + log file only)")
	noDoctor := fset.Bool("no-doctor", false, "skip pre-flight config doctor")
	asciiTUI := fset.Bool("ascii", false, "debug: force ASCII TUI glyphs and stay in the current terminal")
	pick := fset.Bool("pick", false, "always show the startup config menu, even with a single known config")
	noPick := fset.Bool("no-pick", false, "never show the startup config menu (unattended restarts, services)")
	pickTimeout := fset.Int("pick-timeout", 10, "seconds the startup config menu waits before taking the default; 0 disables the countdown")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if *asciiTUI {
		forceASCIITUI()
	}

	cfg, warnings, err := config.Load(*cfgPath)
	if err != nil {
		if isNotExist(err) && !*headless {
			return firstRunAutoStart(*cfgPath)
		}
		if isNotExist(err) {
			// headless mode: print a helpful message instead of a bare load error.
			fmt.Fprintln(os.Stderr,
				"config.yaml not found. Run without --headless to start with a default config,\n"+
					"or create config.yaml manually (see config.example.yaml).")
		}
		return fmt.Errorf("load config: %w", err)
	}

	pickOpts := startupPickOptions{
		Enabled: !*headless && !*noPick,
		Force:   *pick,
		Timeout: time.Duration(*pickTimeout) * time.Second,
	}
	return runNormal(cfg, *cfgPath, *headless, *noDoctor, warnings, !*headless && isOnboardingEmptyConfig(cfg), pickOpts)
}

// startupPickOptions controls the in-app startup config menu (B; see
// internal/ui/config_picker.go). Enabled is the default for an interactive
// start; Force shows the menu even when only one config is known (there is
// still the input line to register another); Timeout is how long the menu
// waits before taking the default so an unattended boot is not stuck on it.
type startupPickOptions struct {
	Enabled bool
	Force   bool
	Timeout time.Duration
}

// isNotExist reports whether err (possibly wrapped) is a file-not-found error.
func isNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist)
}

// watchdogMemoryLimitBytes is a generous soft ceiling on the watchdog's OWN Go
// runtime footprint (heap + stacks + metadata). Normal usage is ~30-50MB; 256MB
// leaves wide headroom (no GC thrashing) while capping any runaway (UI log
// churn, a stuck goroutine) far below anything that matters. This is hygiene,
// NOT a fix for host commit-limit OOM: that killed the watchdog as an innocent
// allocator and no per-process knob (priority/memory-priority/ballast) changes
// it — see docs/dev/BACKLOG.md B109 + the host-memory remediation.
const watchdogMemoryLimitBytes = 256 << 20

// Smoke subprocesses substitute singleton cleanup before entering main.
var killOlderInstances = singleton.KillOlderInstances

// runNormal starts the orchestrator and TUI (or headless drain) with a
// successfully loaded config. Shared by the normal path and firstRunAutoStart.
func runNormal(cfg *config.Config, cfgPath string, headless, noDoctor bool, warnings []string, firstStartInit bool, pickOpts startupPickOptions) error {
	// Cap our own Go heap so a leak can never make the supervisor itself a
	// committer. Soft limit; defers to an explicit operator GOMEMLIMIT.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(watchdogMemoryLimitBytes)
	}

	// B118: as LocalSystem (the NSSM service) the watchdog executes whatever
	// its config names — sing-box, run_by: master/cli client binaries — so a
	// config or binary a non-administrator can change is a path to SYSTEM.
	// Refuse before touching anything (no singleton kill, no guards, no child
	// process). The error lands in the service's stderr log and in
	// watchdog-crash.log. Interactive and elevated-admin runs are unaffected.
	if headless && svctrust.RunningAsLocalSystem() {
		if trust := serviceTrustFindings(cfg, cfgPath); len(trust) > 0 {
			return fmt.Errorf("refusing to run as LocalSystem: these files can be changed by non-administrators, which would let them run code as SYSTEM:\n%s\nfix: install from the release archive into an admin-only folder (e.g. C:\\Program Files\\vpn-pilot) or run scripts\\install-service.ps1 -SecureAcl",
				strings.Join(svctrust.Summarize(trust, 4), "\n"))
		}
	}

	// Single-instance enforcement (must run BEFORE the log file is opened
	// — older watchdog still holds a handle to bin/watchdog.log and
	// rotating it under their feet causes confusing partial-write logs).
	// Kills any other watchdog.exe and orphan sing-box.exe so we inherit
	// a clean slate. Pre-logger output goes to stderr.
	singletonCtx, singletonCancel := context.WithTimeout(context.Background(), 15*time.Second)
	killOlderInstances(singletonCtx, func(level, msg string) {
		fmt.Fprintf(os.Stderr, "%s: %s\n", level, msg)
	})
	singletonCancel()

	log, closer := logger.New(cfg.Logging, headless)
	defer closer.Close()

	bus := events.NewBus()
	cmds := events.NewCommands()
	// A helper process a kill cannot end is abandoned instead of blocking its
	// caller forever (internal/boundedexec); this makes each one visible.
	defer installAbandonReporter(log, bus)()

	// B81: re-configure the process-wide adapter-watcher source with the
	// user's choice from supervisor.adapter_watch_mode. The internal/process
	// init() already picked a source based on VPNPILOT_ADAPTER_WATCH (env);
	// this call lets config.yaml override that choice. Must run BEFORE
	// guards/watchers subscribe so they pick up the right source on first
	// call. An invalid mode shouldn't reach here — config validation
	// rejects unknown values — but a defensive WARN here keeps a stray
	// runtime swap from going silent.
	// B85: thread the project logger through so ipnotify's success line
	// ("event-driven source registered") lands in watchdog.log instead of
	// being lost on stderr — that line is the live evidence B81 is active.
	ipnotifyLog := func(level, msg string) {
		lvl := events.LvlInfo
		switch level {
		case "error":
			lvl = events.LvlError
		case "warn":
			lvl = events.LvlWarn
		}
		logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
	}
	if err := process.ConfigureAdapterWatch(cfg.Supervisor.AdapterWatchMode, ipnotifyLog); err != nil {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("adapter-watch mode %q failed (%v) — keeping current source", cfg.Supervisor.AdapterWatchMode, err))
	}

	// Wintun Conflict Guard — in-process Layer 1. Holds conflicting
	// TUN/Wintun adapters in Disabled state while sing-box owns the
	// default route. Canonical case: Karing's own TUN adapter (Karing
	// ignores its UI "TUN off" flag on reconnect). Extras: user-named
	// adapters via supervisor.tun_guard.extra_adapters. See
	// docs/dev/PLAN.WINTUN-CONFLICT-GUARD.md.
	//
	// defer Release() must come BEFORE defer cancel() in source order so
	// it runs AFTER cancel in LIFO defer execution — that way the guard
	// uses its own short-lived context for Enable-NetAdapter, not the
	// already-cancelled supervisor context.
	guardLog := func(level, msg string) {
		var lvl events.Level
		switch level {
		case wintunguard.LevelError:
			lvl = events.LvlError
		case wintunguard.LevelWarn:
			lvl = events.LvlWarn
		default:
			lvl = events.LvlInfo
		}
		logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
	}
	guard := wintunguard.New(guardLog, "")
	defer guard.Release()

	// DNS Cleanup — companion to wintunguard. Scrubs stale DNS server
	// entries from VPN underlay adapters that are currently Disconnected
	// (typical case: OpenVPN TAP-Windows6 holds internal corp-y DNS
	// after a previous session ended; Windows resolver hangs because
	// those servers are no longer reachable). See
	// docs/dev/PLAN.DNS-CLEANUP.md.
	cleanerLog := func(level, msg string) {
		var lvl events.Level
		switch level {
		case dnscleanup.LevelError:
			lvl = events.LvlError
		case dnscleanup.LevelWarn:
			lvl = events.LvlWarn
		default:
			lvl = events.LvlInfo
		}
		logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
	}
	cleaner := dnscleanup.New(cleanerLog, "")
	defer cleaner.Release()

	// WinINET ProxyOverride Guard (B18) — when the active profile uses a
	// proxy-self-tun client (Karing/v2rayN/Hiddify/Throne/Happ) configured as
	// the Windows system proxy, WinINET clients (Edge, Chrome, IE, .NET)
	// send every request to that loopback proxy. The proxy resolves and
	// routes on its own, outside sing-box — internal corporate names that
	// live in a tunnel-bound DNS server return NXDOMAIN. Guard appends
	// `*.corp-y.example` (etc., gathered from cfg.Routing.Rules) to HKCU
	// ProxyOverride so those names bypass the loopback proxy at the OS
	// level. Acquire is one-shot at startup; WatchRuntime re-applies
	// every 30 s because Karing rewrites ProxyOverride on its own reconnects.
	proxyguardLog := func(level, msg string) {
		var lvl events.Level
		switch level {
		case proxyguard.LevelError:
			lvl = events.LvlError
		case proxyguard.LevelWarn:
			lvl = events.LvlWarn
		default:
			lvl = events.LvlInfo
		}
		logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
	}
	pguard := proxyguard.New(proxyguardLog)

	// NRPT Guard (B18.NRPT) — Windows Name Resolution Policy Table rules
	// (e.g. ".corp-y.example → 192.0.2.53") are persisted in the registry but
	// historically created by hand. After reboot or registry refresh they
	// disappear, breaking split-DNS for internal corp names. Guard mirrors
	// proxyguard: Acquire enumerates existing rules and Adds any missing
	// ones; WatchRuntime re-Acquires on a 30-second cadence (idempotent —
	// only adds what is missing); Release is a no-op because NRPT rules are
	// designed to survive process restart. Source: cfg.NRPT.Rules.
	nrptguardLog := func(level, msg string) {
		var lvl events.Level
		switch level {
		case nrptguard.LevelError:
			lvl = events.LvlError
		case nrptguard.LevelWarn:
			lvl = events.LvlWarn
		default:
			lvl = events.LvlInfo
		}
		logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
	}
	nguard := nrptguard.New(nrptguardLog)

	// Killswitch (B264): routing rules marked killswitch: true become one
	// persistent Windows Firewall rule that lets their networks leave only
	// through the sing-box TUN — also while sing-box restarts or the pilot is
	// down. Rewritten on start and on applied switches; never removed on exit.
	killswitchLog := func(level, msg string) {
		lvl := events.LvlInfo
		switch level {
		case killswitch.LevelError:
			lvl = events.LvlError
		case killswitch.LevelWarn:
			lvl = events.LvlWarn
		}
		logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
	}
	kguard := killswitch.New(killswitchLog)

	// Host fallback (B266): the names in host_fallback keep working by their
	// last known address while DNS gives none — a marked block in the Windows
	// hosts file, removed when DNS answers again and on exit. Release is
	// deferred before cancel for the same reason as the wintunguard one above.
	hostpinLog := func(level, msg string) {
		lvl := events.LvlInfo
		switch level {
		case hostpin.LevelError:
			lvl = events.LvlError
		case hostpin.LevelWarn:
			lvl = events.LvlWarn
		}
		logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
	}
	hguard := hostpin.New(hostpinLog)
	defer hguard.Release()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		<-sigCh
		logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "", "signal received, shutting down")
		cancel()
	}()

	g, gctx := errgroup.WithContext(ctx)

	var preflightDone chan struct{}
	var firstStartReady chan []string
	var configReady chan events.CmdSelectStartupConfig
	var startupSelection events.CmdSelectStartupConfig
	var registry *configset.Registry
	startupAlerts := startupEnvironmentAlerts(log, bus)
	profileClients := buildProfileClientRows(cfg)
	if !headless {
		firstStartReady = make(chan []string, 1)
		// Startup config menu. It is a gate, not a dialog: the supervisor
		// parks below until the answer arrives, and everything that touches
		// the system (sing-box, guards, doctor, orchestrator) runs after it.
		var picker *ui.StartupPicker
		if pickOpts.Enabled && !firstStartInit {
			picker, registry = buildStartupPicker(cfgPath, configset.DefaultPath(), pickOpts, log, bus)
		}
		if picker != nil {
			configReady = make(chan events.CmdSelectStartupConfig, 1)
		}
		ui.PrepareStartupWindow()
		g.Go(func() error {
			// B119: the TUI edits its own copy; cfg itself becomes the
			// orchestrator's published snapshot below and is never shared.
			if err := ui.Run(gctx, bus, cmds, cfg.Supervisor.MaxRestarts, cfg.DefaultProfile, profileClients, nil, startupAlerts, cfg.Clone(), cfgPath, firstStartInit, picker); err != nil {
				return fmt.Errorf("ui: %w", err)
			}
			cancel()
			return nil
		})
		preflightDone = watchPreflightCommands(gctx, cmds, cancel, firstStartReady, configReady)
	}

	for _, w := range warnings {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "", w)
	}

	// Startup config gate. Nothing above this point has touched the system;
	// everything below (bundled sing-box check, guards, doctor, orchestrator)
	// runs against whatever config the user picked here.
	if configReady != nil {
		select {
		case startupSelection = <-configReady:
			cfg, cfgPath = adoptPickedConfig(startupSelection.Path, cfg, cfgPath, log, bus, profileClients, registry, ipnotifyLog)
		case <-gctx.Done():
			if preflightDone != nil {
				close(preflightDone)
			}
			if waitErr := g.Wait(); waitErr != nil && !errors.Is(waitErr, context.Canceled) {
				return waitErr
			}
			return nil
		}
	}

	var firstStartSelected []string
	if firstStartInit && !headless {
		select {
		case firstStartSelected = <-firstStartReady:
			logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
				"first-start confirmation received; scanning VPN clients")
		case <-gctx.Done():
			if preflightDone != nil {
				close(preflightDone)
			}
			if waitErr := g.Wait(); waitErr != nil && !errors.Is(waitErr, context.Canceled) {
				return waitErr
			}
			return nil
		}
	}
	ensureBundledSingBox(cfg, headless, log, bus)
	if firstStartInit {
		summary, backupPath, err := initializeFirstStartConfig(cfg, cfgPath, firstStartSelected)
		if err != nil {
			logger.Forward(log, bus, events.LvlError, events.SrcSupervisor, "", err.Error())
		} else {
			replaceProfileClientRows(profileClients, buildProfileClientRows(cfg))
			// B119: the TUI started with its own copy before discovery ran;
			// hand it the initialized config explicitly. B124: through the
			// state board, so it cannot be dropped: a lost snapshot would
			// leave the TUI editing a config that no longer matches the disk.
			bus.Publish(events.Event{Kind: events.ConfigApplied, At: time.Now(), Config: cfg.Clone()})
			logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
				"defaulted routing.auto_bootstrap to true (new config)")
			if cfg.SingBox.TUNStrictRoute != nil && *cfg.SingBox.TUNStrictRoute {
				logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
					"defaulted singbox.tun_strict_route to true (new config)")
			}
			logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
				formatAutoInitSummary(summary, backupPath))
			if cfg.DefaultProfile != "" {
				bus.Publish(events.Event{Kind: events.ProfileSwitched, At: time.Now(), Profile: cfg.DefaultProfile})
			}
			for _, skipped := range summary.Skipped {
				logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, skipped,
					fmt.Sprintf("auto-init detected %q but skipped it because adapter/port/path was incomplete", skipped))
			}
			for _, dup := range summary.Duplicates {
				logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
					fmt.Sprintf("auto-init skipped %s — same adapter, one underlay must have one client (B22)", dup))
			}
		}
	}

	// Crash-recovery journal (B26) + pre-start sweep. The sweep undoes
	// residue of a previous session that died without Release (Disabled
	// adapters from wintunguard/arbitration, stale lock). It runs BEFORE
	// the guards Acquire: an adapter our dead session left Disabled must be
	// re-enabled first, otherwise Acquire sees "already Disabled", skips it
	// and Release never re-enables it (see PLAN.JOURNAL.md Risk). The
	// stale-TUN sweep is intentionally absent here — cleanupTUN owns that
	// in-process; the full sweep lives in `watchdog recover`.
	jnl := journal.New(journal.DefaultPath())
	guard.SetJournal(jnl)
	prestart := recovery.New(guardLog, recovery.Options{
		JournalPath: jnl.Path(),
		LockPath:    wintunguard.DefaultLockPath(),
	})
	if _, err := prestart.Run(gctx); err != nil {
		// A concurrent watchdog should be impossible after KillOlderInstances;
		// log and continue — the guards still own their own state.
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("pre-start recovery sweep skipped: %v", err))
	}

	// Acquire wintunguard + dnscleanup BEFORE doctor.Run so the doctor
	// observes the cleaned state and does not emit findings that we are
	// about to fix anyway (stale DNS on disconnected VPN adapters, etc.).
	//
	// B147: every guard's set is derived through the binder, which re-derives
	// it on each applied profile switch / config reload (orchestrator active
	// observer below) instead of living on the startup snapshot forever.
	binder := newGuardBinder(func(msg string) {
		logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "", msg)
	},
		&binding[string]{
			name:   "wintunguard",
			derive: wintunguard.AdaptersForProfile,
			acquire: func(ctx context.Context, next, prev []string) {
				if prev == nil {
					guard.Acquire(ctx, next)
					return
				}
				guard.Retarget(ctx, next) // re-enables what the old profile needed
			},
			watch: func(ctx context.Context, _ []string) { guard.WatchRuntime(ctx) },
		},
		&binding[string]{
			name: "dnscleanup",
			derive: func(c *config.Config, _ string) []string {
				return dnscleanup.AdaptersForConfig(c)
			},
			acquire: func(ctx context.Context, next, prev []string) {
				if prev == nil {
					// The startup pass keeps its per-adapter debug trail.
					cleaner.Acquire(ctx, dnscleanup.AdaptersForConfigDebug(cfg, cleanerLog))
					return
				}
				if added := newMembers(next, prev); len(added) > 0 {
					cleaner.Acquire(ctx, added)
				}
			},
			watch: cleaner.WatchRuntime,
		},
		// Domains bound to tunnel outbounds plus the tunnel bootstrap endpoints
		// (tun_route_exclude_address): the latter keep AnyConnect's SSL control
		// channel off the loopback proxy (proxyguard/endpoints.go, 2026-09-03).
		// Append-only: entries of a profile left behind stay in ProxyOverride.
		proxyGuardBinding(pguard, proxyguardLog),
		&binding[config.NRPTRule]{
			name: "nrptguard",
			derive: func(c *config.Config, _ string) []config.NRPTRule {
				return nrptguard.RulesForConfig(c)
			},
			acquire: func(ctx context.Context, next, _ []config.NRPTRule) { nguard.Acquire(ctx, next) },
			watch:   nguard.WatchRuntime,
		},
		killswitchBinding(kguard, sbgen.TUNAddress(), killswitchLog),
		hostpinBinding(hguard, sbgen.TUNAddress()),
	)
	activeProfile := cfg.DefaultProfile
	if startupSelection.Profile != "" && configset.SamePath(startupSelection.Path, cfgPath) {
		if _, ok := cfg.Profiles[startupSelection.Profile]; ok {
			activeProfile = startupSelection.Profile
		} else {
			logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "", fmt.Sprintf("startup profile %q is no longer available; using %q", startupSelection.Profile, activeProfile))
		}
	}
	if configReady != nil && activeProfile != "" {
		bus.Publish(events.Event{Kind: events.ProfileSwitched, At: time.Now(), Profile: activeProfile})
	}
	binder.prime(gctx, cfg, activeProfile)

	// Tunnel health: detect "zombie" tunnels where adapter is Up but
	// actual traffic doesn't flow (typical after multiple watchdog
	// restarts on a live VPN session). The Start() entry point runs a
	// synchronous startup probe and then spawns one watcher goroutine
	// per tunnel adapter — each watcher reacts to LinkUp / LinkDown
	// transitions and drives the recovery state machine
	// (Disable+Enable adapter → service restart → kind-specific) with
	// a 5-minute rate limit per client. After 3 failed steps the loop
	// escalates to a manual-action RuntimeAlert. See
	// PLAN.TUNNEL-HEALTH.md.
	healthLog := func(level, msg string) {
		var lvl events.Level
		switch level {
		case tunnelhealth.LevelError:
			lvl = events.LvlError
		case tunnelhealth.LevelWarn:
			lvl = events.LvlWarn
		default:
			lvl = events.LvlInfo
		}
		logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
	}
	// Internet-uplink verdict (supervisor.offline_gate, internal/uplink). Built
	// before the guards that consult it; CLI clients read it process-wide, the
	// orchestrator's probe loops through SetUplinkGate below.
	uplinkMon := newUplinkMonitor(cfg, log, bus)
	if cfg.Supervisor.OfflineGate != config.OfflineGateOff {
		activator.SetNetGate(uplinkMon)
		g.Go(func() error {
			uplinkMon.Run(gctx)
			return nil
		})
	}

	health := tunnelhealth.New(healthLog)
	health.SetOfflineGate(uplinkMon.Offline)
	// Data plane (2026-11-02): the per-client verdict goes to the client card
	// through the state board; a confirmed-dead tunnel is reconnected through
	// its own activator (supervisor.tunnel_recovery, rate-limited inside the
	// guard); the background re-check runs every tunnel_check_interval.
	health.SetDataSink(func(s events.TunnelDataStat) {
		bus.Publish(events.Event{Kind: events.TunnelDataChecked, At: s.At, TunnelData: s})
	})
	health.SetCheckInterval(cfg.Supervisor.TunnelCheckInterval)
	health.SetRecovery(cfg.Supervisor.TunnelRecovery, func(client, reason string) {
		select {
		case cmds.In <- events.CmdReconnectClient{Name: client, Reason: reason}:
		default:
			logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, client,
				"tunnel-health: reconnect request dropped — command queue full")
		}
	})
	// tunnelhealth.Start runs the synchronous startup probe and then keeps one
	// watcher goroutine per tunnel adapter, reacting to LinkUp / LinkDown
	// transitions to re-probe and (if zombie) drive the auto-recovery state
	// machine. The binder starts it after the doctor, like before.
	binder.add(gctx, cfg, activeProfile, &binding[tunnelhealth.TunnelClient]{
		name: "tunnelhealth",
		derive: func(c *config.Config, _ string) []tunnelhealth.TunnelClient {
			return tunnelhealth.TunnelsForConfig(c)
		},
		watch: func(ctx context.Context, set []tunnelhealth.TunnelClient) {
			if err := health.Start(ctx, bus, set); err != nil && ctx.Err() == nil {
				logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "", "tunnel-health: "+err.Error())
			}
		},
	})

	// Pre-flight doctor. Findings are forwarded to the log and kept to seed
	// the TUI Config checks panel.
	//
	// ERROR handling differs by UI mode:
	//   headless / service  — abort immediately so nssm/SCM can report the
	//                         error and restart with a corrected config.
	//   interactive TUI     — do NOT abort; the TUI shows ERRORs in Config
	//                         checks so the user can fix via wizard without
	//                         leaving the app. Fresh-install with no sing-box
	//                         binary must still open the TUI.
	findings := doctor.Run(cfg, doctor.LiveSystem(), activeProfile)
	for _, f := range findings {
		logger.Forward(log, bus, f.Level.AsLogLevel(), events.SrcSupervisor, f.Client, formatFinding(f))
	}
	if doctor.HasErrors(findings) && !noDoctor && headless {
		return fmt.Errorf("config doctor reported errors; fix them or rerun with --no-doctor")
	}
	if !headless {
		bus.Publish(events.Event{Kind: events.ConfigChecked, At: time.Now(), Findings: convertFindingsForUI(findings)})
	}
	if preflightDone != nil {
		close(preflightDone)
	}
	if err := gctx.Err(); err != nil {
		if waitErr := g.Wait(); waitErr != nil && !errors.Is(waitErr, context.Canceled) {
			return waitErr
		}
		return nil
	}

	// The guards' watch loops, all on sets the binder derives and rebinds:
	//   dnscleanup   — Reset whenever a guarded adapter goes non-Up mid-session
	//                  (Cisco/OpenVPN disconnect).
	//   proxyguard   — Karing rewrites HKCU ProxyOverride on its own reconnects;
	//                  re-apply the exemptions on a 30-second cadence.
	//   nrptguard    — NRPT rules vanish after reboot / registry refresh /
	//                  third-party DNS tooling; idempotent re-Acquire. Release is
	//                  intentionally not deferred — see package doc.
	//   wintunguard  — Karing turns its own TUN back on at every reconnect;
	//                  re-Disable the held adapters.
	//   tunnelhealth — zombie-tunnel watch per tunnel adapter.
	// proxyhealth joins below. Every loop lives until gctx cancels; the binder
	// goroutine stops them all before g.Wait returns, so the deferred Release
	// calls never race a loop.

	// proxyhealth.Watch — alert-only resource watch over run_by=user proxy
	// underlays (Karing et al.). Liveness/adapter/DNS/egress/proxy-port-down
	// watchers all read green while the underlay core leaks OS threads/handles
	// (Karing measured ~840 threads/h, ~9200 handles/h — ~1GB/h of committed
	// thread stacks that feed the host commit-exhaustion which OOM-kills the
	// watchdog). This polls each proxy client's listener process and raises a
	// RuntimeAlert (SevWarn, restart-the-client CTA) when its handle/thread
	// count crosses a leak threshold, escalating to SevError once the sing-box
	// log pipeline reports that the same underlay is also rejecting upstream
	// socks5 connections (the two independent signals are wired together via
	// orch.SetUpstreamRejectSink below). Every sweep also publishes an
	// UnderlayResourceChecked snapshot so the TUI shows the underlay's condition
	// continuously. NEVER mutates the client (B16: user owns the process;
	// alert-only). No-op when no proxy underlays are configured.
	proxyhealthLog := func(level, msg string) {
		lvl := events.LvlInfo
		switch level {
		case proxyhealth.LevelWarn:
			lvl = events.LvlWarn
		case proxyhealth.LevelError:
			lvl = events.LvlError
		}
		logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
	}
	proxyhealthAlert := func(f events.ConfigFinding) {
		bus.Publish(events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: f})
	}
	proxyhealthSnapshot := func(stats []events.UnderlayResourceStat) {
		select {
		case bus.Events <- events.Event{Kind: events.UnderlayResourceChecked, At: time.Now(), UnderlayResources: stats}:
		default:
		}
	}
	// Built unconditionally (B147): a proxy underlay added on the fly must be
	// watched without a restart, and the orchestrator's reject/flap sinks must
	// already point at a guard when it arrives.
	underlayWatch := proxyhealth.New(proxyhealthLog, proxyhealthAlert, proxyhealthSnapshot)
	binder.add(gctx, cfg, activeProfile, &binding[proxyhealth.Client]{
		name: "proxyhealth",
		derive: func(c *config.Config, _ string) []proxyhealth.Client {
			return proxyhealth.ClientsForConfig(c)
		},
		watch: underlayWatch.Watch,
	})
	// leakwatch.Watch — alert-only watch over the one egress path sing-box
	// structurally cannot capture: loopback. The TUN intercepts what the OS
	// routes, and 127.0.0.1 is never routed, so an application that cached an
	// underlay's local proxy address leaves through that underlay's exit with
	// routing.rules never consulted; Windows Firewall cannot close it either
	// (loopback is exempt from its filters). Seen in practice: several
	// applications kept bypassing the pilot this way while every other
	// watcher read green.
	// This raises a RuntimeAlert naming the process and the port, watches that
	// the pilot still holds its own reclaimed inbound ports, and flags a system
	// proxy pointing anywhere but at the pilot. Socket eviction is opt-in.
	leakwatchLog := func(level, msg string) {
		lvl := events.LvlInfo
		switch level {
		case leakwatch.LevelWarn:
			lvl = events.LvlWarn
		case leakwatch.LevelError:
			lvl = events.LvlError
		}
		logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
	}
	leakwatchAlert := func(f events.ConfigFinding) {
		bus.Publish(events.Event{Kind: events.RuntimeAlert, At: time.Now(), RuntimeAlert: f})
	}
	binder.add(gctx, cfg, activeProfile, leakWatchBinding(leakwatch.New(cfg, leakwatchLog, leakwatchAlert)))
	if doors, seats := leakwatch.DoorsForConfig(cfg), leakwatch.SeatsForConfig(cfg); len(doors) > 0 || len(seats) > 0 {
		// Publish the port map before the watch starts. External tooling (the
		// machine's failover proxy, above all) has to pick a path that survives
		// the pilot being down, and the only sound choice is an underlay port.
		// Hard-coding one is what broke on 2026-09-15: the pilot reclaimed the
		// underlay's historical port, the failover kept pointing at it, and its
		// last resort silently became a third route into the pilot. A published
		// map lets a reader check ownership instead of assuming it.
		if pf, err := leakwatch.WritePortsFile(leakwatch.PortsFileName, cfg, time.Now()); err != nil {
			logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
				"port map: could not publish "+leakwatch.PortsFileName+": "+err.Error())
		} else {
			logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
				fmt.Sprintf("port map: published %s (%d pilot ports, %d underlay ports)",
					leakwatch.PortsFileName, len(pf.Pilot), len(pf.Underlay)))
		}
	}
	binder.start(gctx)
	g.Go(func() error {
		binder.run(gctx)
		return nil
	})

	orch := orchestrator.New(cfg, bus, cmds, log)
	orch.SetJournal(jnl)
	// nrpt.rules[].client: the corp resolvers of a client's NRPT rule leave
	// the rule while the fail-closed guard holds that client down (see
	// nrptguard.SetClientDown) and come back on its first Up.
	orch.SetClientDownObserver(nguard.SetClientDown)
	orch.SetUpstreamRejectSink(underlayWatch.NoteReject)
	// Third underlay signal: proxy-listener flaps that the attach activator
	// absorbed inside its recovery window. Individually invisible (two log
	// lines, no finding); as a rate they are the difference between "a GUI
	// restarted its listener" and "this underlay is unstable".
	orch.SetListenerFlapSink(underlayWatch.NoteListenerFlap)
	// tunnel-health's in-band trigger: sing-box timing out on a destination it
	// routed through a tunnel client re-checks that client's data plane now,
	// instead of at the next background tick.
	orch.SetEgressFailureObserver(func(f process.EgressFailure) {
		health.NoteEgressFailure(f.Via, f.Host, f.Cause)
	})
	if cfg.Supervisor.OfflineGate != config.OfflineGateOff {
		orch.SetUplinkGate(uplinkMon)
	}
	// run_by=cli clients dial only once sing-box runs (bounded wait): an
	// underlay routed through a policy exit must not handshake over the raw
	// uplink while the TUN is still coming up.
	activator.SetRoutingGate(orch)
	// B147: host guards follow the profile and snapshot the orchestrator runs.
	orch.SetActiveObserver(binder.notify)
	orch.SetDoctor(func(profile string) []events.ConfigFinding {
		// B119: judge the snapshot the orchestrator runs on, not the pointer
		// the TUI edits.
		return convertFindingsForUI(doctor.Run(orch.Config(), doctor.LiveSystem(), profile))
	})
	// B133.detect trigger surface: the pre-flight doctor above runs before
	// sing-box starts, when the TUN is down and checkTUNTCPPlane is silent by
	// contract. The orchestrator re-runs just that check after every sing-box
	// (re)start and on a slow periodic tick, alert-only.
	orch.SetTUNPlaneCheck(func() []events.ConfigFinding {
		return convertFindingsForUI(doctor.TUNPlaneCheck(orch.Config(), doctor.LiveSystem()))
	})

	g.Go(func() error {
		return orch.RunProfile(gctx, activeProfile)
	})

	if headless {
		g.Go(func() error {
			for {
				select {
				case <-gctx.Done():
					return nil
				case <-bus.Events:
				case <-bus.Logs:
				}
			}
		})
	}

	err := g.Wait()
	if err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "", "shutdown complete")
	return nil
}

func startupEnvironmentAlerts(log zerolog.Logger, bus *events.Bus) []ui.StartupAlert {
	// Surface which PowerShell the runtime resolved (pwsh 7 when machine-wide,
	// else Windows PowerShell 5.1). Logged once so a pwsh-only regression on a
	// machine that has pwsh installed is diagnosable from the log alone.
	logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "", "PowerShell host: "+sysexe.Path("powershell"))

	elevated, err := admin.IsElevated()
	if err != nil {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "", "could not check Administrator elevation: "+err.Error())
		return nil
	}
	if elevated {
		return nil
	}
	const msg = "watchdog is not running as Administrator; sing-box TUN will fail with Access is denied"
	logger.Forward(log, bus, events.LvlError, events.SrcSupervisor, "", msg)
	return []ui.StartupAlert{{
		Title: i18n.Text("Запустите от имени администратора", "Run as Administrator"),
		Lines: []string{
			i18n.Text("sing-box не сможет создать TUN-интерфейс без elevated-прав Windows.",
				"sing-box needs Windows administrator privileges to create its TUN interface."),
			i18n.Text("Закройте это окно и запустите watchdog.exe через Run as administrator.",
				"Close this window and use Run as administrator to start watchdog.exe."),
		},
		Error: true,
	}}
}

// configRegistryMu serialises access to the config registry: the TUI writes to
// it from the picker goroutine (registering a config the user typed in) and the
// supervisor writes to it from this goroutine (recording the selection).
var configRegistryMu sync.Mutex

const (
	configLaunchNoteRU = "запущен через --config"
	configLaunchNoteEN = "launched with --config"
)

// buildStartupPicker loads the alias registry, seeds it with the configs we can
// see, and turns it into menu rows. It returns nil when there is nothing worth
// asking about: one known config and no explicit --pick.
//
// Seeding is deliberately narrow — the config we were launched with, plus
// config.yaml and every config*.yaml next to it that a generator stamped with
// "# pilot-derived-from:" (derivedConfigs). Everything else joins the registry
// only when the user types its name into the menu's input line.
func buildStartupPicker(cfgPath, regPath string, opts startupPickOptions, log zerolog.Logger, bus *events.Bus) (*ui.StartupPicker, *configset.Registry) {
	reg, err := configset.Load(regPath)
	if err != nil {
		// A hand-edited registry with a typo must not block startup: the menu
		// falls back to the seeded defaults and says so.
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("config registry %s could not be read (%v); starting from defaults", regPath, err))
	}

	baseDir := filepath.Dir(configset.NormalizePath(cfgPath))
	changed := false
	if _, added := reg.EnsureEntry(cfgPath, "", configLaunchNoteEN); added {
		changed = true
	}
	for _, candidate := range append([]string{filepath.Join(baseDir, "config.yaml")}, derivedConfigs(baseDir)...) {
		if st, statErr := os.Stat(candidate); statErr != nil || st.IsDir() {
			continue
		}
		if _, added := reg.EnsureEntry(candidate, "", ""); added {
			changed = true
		}
	}
	if changed {
		configRegistryMu.Lock()
		saveErr := reg.Save()
		configRegistryMu.Unlock()
		if saveErr != nil {
			logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("config registry could not be written (%v); aliases will not persist", saveErr))
		}
	}

	choices := make([]ui.ConfigChoice, 0, len(reg.Configs))
	for _, e := range reg.Configs {
		note := e.Note
		if note == configLaunchNoteRU || note == configLaunchNoteEN {
			note = i18n.Text(configLaunchNoteRU, configLaunchNoteEN)
		}
		if fresh := freshnessNote(e.Path); fresh != "" {
			if note == "" {
				note = fresh
			} else {
				note += " — " + fresh
			}
		}
		if configset.SamePath(e.Path, reg.Last.Path) {
			mark := i18n.Text("последний запуск", "last launch")
			if !reg.Last.VerifiedAt.IsZero() {
				mark = i18n.Text("последний запуск, проверен", "last launch (verified)")
			}
			if note == "" {
				note = mark
			} else {
				note += " — " + mark
			}
		}
		missing := false
		if st, statErr := os.Stat(e.Path); statErr != nil || st.IsDir() {
			missing = true
		}
		choices = append(choices, ui.ConfigChoice{Alias: e.Alias, Path: e.Path, Note: note, Missing: missing})
	}
	if len(choices) < 2 && !opts.Force {
		profiles, _ := startupProfiles(cfgPath)
		if len(profiles) < 2 {
			return nil, reg
		}
	}

	def := cfgPath
	// Resume what actually worked last time, not merely what was chosen: an
	// unattended countdown must not land on a config that died on startup.
	if reg.Last.Path != "" && !reg.Last.VerifiedAt.IsZero() {
		if st, statErr := os.Stat(reg.Last.Path); statErr == nil && !st.IsDir() {
			def = reg.Last.Path
		}
	}

	return &ui.StartupPicker{
		Profiles: startupProfiles,
		Choices:  choices,
		Default:  def,
		Timeout:  opts.Timeout,
		BaseDir:  baseDir,
		Validate: func(raw string) (string, []string, error) {
			return configset.Validate(raw, baseDir)
		},
		Save: func(alias, path string) error {
			configRegistryMu.Lock()
			defer configRegistryMu.Unlock()
			if _, addErr := reg.Add(alias, path); addErr != nil {
				return addErr
			}
			return reg.Save()
		},
	}, reg
}

// Derived configs. A generator script that builds one config from another
// stamps its output with comment lines the pilot reads without knowing which
// recipe wrote them:
//
//	# pilot-derived-from: config.yaml       the source, relative to this file
//	# pilot-probe: host:port host:port      exits bin\start.ps1 TCP-probes
//
// The marker may sit anywhere in the file (a generator writes it where its
// own comment block is), on its own comment line.
var derivedFromMarker = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*pilot-derived-from:[ \t]*(\S[^\r\n]*?)[ \t]*\r?$`)

// derivedFrom returns the source file a derived config names, resolved
// against the config's own directory; "" when the file is not derived.
func derivedFrom(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	m := derivedFromMarker.FindSubmatch(data)
	if m == nil {
		return ""
	}
	src := string(m[1])
	if !filepath.IsAbs(src) {
		src = filepath.Join(filepath.Dir(path), src)
	}
	return src
}

// derivedConfigs lists the config*.yaml files in dir that carry the
// pilot-derived-from marker, sorted; config.example.yaml never qualifies.
func derivedConfigs(dir string) []string {
	matches, _ := filepath.Glob(filepath.Join(dir, "config*.yaml"))
	var out []string
	for _, p := range matches {
		if strings.EqualFold(filepath.Base(p), "config.example.yaml") {
			continue
		}
		if derivedFrom(p) != "" {
			out = append(out, p)
		}
	}
	return out
}

// freshnessNote carries over the two staleness facts the old console picker
// showed, since a stale derived config is invisible until routing misbehaves:
//
//   - a derived config older than its source means edits to the source have
//     not been re-applied to it;
//   - local rule-set lists older than two weeks stop matching new ranges and
//     domains silently. Their age comes from bin/sing-box/geo-rulesets.json,
//     the manifest the script that maintains them writes.
//
// Rebuilding and updating stay in the generator scripts — the menu only reports.
func freshnessNote(path string) string {
	src := derivedFrom(path)
	if src == "" {
		return ""
	}
	var parts []string
	if derived, err := os.Stat(path); err == nil {
		if source, err := os.Stat(src); err == nil && source.ModTime().After(derived.ModTime()) {
			days := source.ModTime().Sub(derived.ModTime()).Hours() / 24
			parts = append(parts, fmt.Sprintf(i18n.Text("устарел на %.1f д (%s новее)", "%.1f days behind %s"), days, filepath.Base(src)))
		}
	}
	if age, ok := geoRuleSetAgeDays(); ok && age > 14 {
		parts = append(parts, fmt.Sprintf(i18n.Text("гео-списки %d д", "geo rule lists: %d days old"), age))
	}
	return strings.Join(parts, ", ")
}

// geoRuleSetAgeDays reads bin/sing-box/geo-rulesets.json (its "updatedAt" is
// written by the rule-set updater script) and returns how old the lists are.
func geoRuleSetAgeDays() (int, bool) {
	exe, err := os.Executable()
	if err != nil {
		return 0, false
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "sing-box", "geo-rulesets.json"))
	if err != nil {
		return 0, false
	}
	var manifest struct {
		UpdatedAt time.Time `json:"updatedAt"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil || manifest.UpdatedAt.IsZero() {
		return 0, false
	}
	return int(time.Since(manifest.UpdatedAt).Hours() / 24), true
}

// adoptPickedConfig swaps the config the process was launched with for the one
// chosen in the startup menu. It runs before anything has been started, so the
// swap is a plain reload — with two exceptions that were already consumed by
// the time the menu appeared, and are reported instead of silently ignored:
// the logging section (the log file is already open) and MaxRestarts (handed
// to the TUI by value). AdapterWatchMode is simply re-applied.
func adoptPickedConfig(
	picked string,
	cur *config.Config,
	curPath string,
	log zerolog.Logger,
	bus *events.Bus,
	profileClients map[string][]ui.ClientRow,
	reg *configset.Registry,
	ipnotifyLog func(level, msg string),
) (*config.Config, string) {
	markSelected := func(path string) {
		if reg == nil {
			return
		}
		configRegistryMu.Lock()
		defer configRegistryMu.Unlock()
		reg.MarkSelected(path)
		if err := reg.Save(); err != nil {
			logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("could not record the selected config (%v)", err))
		}
	}

	if picked == "" || configset.SamePath(picked, curPath) {
		logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
			fmt.Sprintf("startup menu: keeping %s", curPath))
		markSelected(curPath)
		return cur, curPath
	}

	newCfg, newWarnings, err := config.Load(picked)
	if err != nil {
		// The menu validated this file through the same loader, so this means
		// it changed underfoot. Keep running the config we already have.
		logger.Forward(log, bus, events.LvlError, events.SrcSupervisor, "",
			fmt.Sprintf("startup menu picked %s but it no longer loads (%v); staying on %s", picked, err, curPath))
		markSelected(curPath)
		return cur, curPath
	}
	for _, w := range newWarnings {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "", w)
	}

	if !reflect.DeepEqual(cur.Logging, newCfg.Logging) {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("%s has a different logging section; the log file opened from %s stays in effect until the next restart",
				filepath.Base(picked), filepath.Base(curPath)))
	}
	if cur.Supervisor.MaxRestarts != newCfg.Supervisor.MaxRestarts {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("supervisor.max_restarts differs (%d -> %d); the TUI shows the launch value until the next restart",
				cur.Supervisor.MaxRestarts, newCfg.Supervisor.MaxRestarts))
	}
	if cur.Supervisor.AdapterWatchMode != newCfg.Supervisor.AdapterWatchMode {
		if err := process.ConfigureAdapterWatch(newCfg.Supervisor.AdapterWatchMode, ipnotifyLog); err != nil {
			logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
				fmt.Sprintf("adapter-watch mode %q failed (%v) — keeping current source", newCfg.Supervisor.AdapterWatchMode, err))
		}
	}

	replaceProfileClientRows(profileClients, buildProfileClientRows(newCfg))
	// B119: hand the TUI the snapshot AND its new on-disk location, so the
	// wizard/editors save into the config that is actually running. B124:
	// through the state board, which cannot drop it.
	bus.Publish(events.Event{Kind: events.ConfigApplied, At: time.Now(), Config: newCfg.Clone(), ConfigPath: picked})

	logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("startup menu: switched to %s", picked))
	markSelected(picked)
	return newCfg, picked
}

func startupProfiles(path string) ([]string, error) {
	cfg, _, err := config.Load(path)
	if err != nil {
		return nil, err
	}
	var names []string
	for name := range cfg.Profiles {
		if name != cfg.DefaultProfile {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if _, ok := cfg.Profiles[cfg.DefaultProfile]; ok {
		names = append([]string{cfg.DefaultProfile}, names...)
	}
	return names, nil
}

func watchPreflightCommands(ctx context.Context, cmds *events.Commands, cancel context.CancelFunc, firstStartReady chan<- []string, configReady chan<- events.CmdSelectStartupConfig) chan struct{} {
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-done:
				return
			case cmd := <-cmds.In:
				switch c := cmd.(type) {
				case events.CmdShutdown:
					cancel()
					return
				case events.CmdContinueFirstStart:
					if firstStartReady != nil {
						select {
						case firstStartReady <- c.SelectedClients:
						default:
						}
					}
				case events.CmdSelectStartupConfig:
					if configReady != nil {
						select {
						case configReady <- c:
						default:
						}
					}
				}
			}
		}
	}()
	return done
}

// buildProfileClientRows projects every declared profile into the ordered
// ClientRow slice the TUI renders. The map is passed to ui.Run once at
// startup; the orchestrator emits ProfileSwitched events to tell the TUI
// which slice is currently active.
func buildProfileClientRows(cfg *config.Config) map[string][]ui.ClientRow {
	out := make(map[string][]ui.ClientRow, len(cfg.Profiles))
	for name, members := range cfg.Profiles {
		rows := make([]ui.ClientRow, 0, len(members))
		for _, cname := range members {
			spec, ok := cfg.Clients[cname]
			if !ok {
				continue
			}
			rows = append(rows, ui.ClientRow{
				Name:            cname,
				Hint:            spec.Hint,
				RunBy:           spec.RunBy,
				Type:            spec.Type,
				Kind:            spec.Kind,
				Color:           spec.Color,
				Path:            spec.Path,
				Args:            spec.Args,
				Adapter:         spec.Adapter,
				Port:            spec.Port,
				Stop:            spec.Stop,
				ShutdownTimeout: spec.ShutdownTimeout,
				CLI:             spec.CLI,
				ConnectArgs:     spec.ConnectArgs,
				DisconnectArgs:  spec.DisconnectArgs,
				Profile:         spec.Profile,
				AdapterWatcher:  spec.AdapterWatcher,
				WaitForUp:       spec.WaitForUp,
			})
		}
		out[name] = rows
	}
	return out
}

func replaceProfileClientRows(dst, src map[string][]ui.ClientRow) {
	for k := range dst {
		delete(dst, k)
	}
	for k, v := range src {
		dst[k] = v
	}
}

func formatAutoInitSummary(summary wizard.AutoInitSummary, backupPath string) string {
	parts := []string{"first-start config initialization complete"}
	if len(summary.Clients) > 0 {
		parts = append(parts, "clients="+strings.Join(summary.Clients, ","))
	} else {
		parts = append(parts, "clients=none")
	}
	if len(summary.Skipped) > 0 {
		parts = append(parts, "skipped="+strings.Join(summary.Skipped, ","))
	}
	if len(summary.Duplicates) > 0 {
		parts = append(parts, "duplicates="+strings.Join(summary.Duplicates, ","))
	}
	if backupPath != "" {
		parts = append(parts, "backup="+backupPath)
	}
	return strings.Join(parts, " ")
}

// formatFinding is the canonical "[LVL] field: message" line format used by
// log-forwarding so startup logs and TUI doctor findings use the same shape.
func formatFinding(f doctor.Finding) string {
	msg := fmt.Sprintf("[doctor/%s] %s: %s", f.Level, f.Field, f.Message)
	if f.Suggestion != "" {
		msg += " — " + f.Suggestion
	}
	return msg
}

// convertFindingsForUI maps doctor.Finding → events.ConfigFinding so the
// ui package doesn't have to import internal/doctor (circular) and the event
// payload stays a plain-data struct. Wired in C3 when ui.Run grows the arg.
func convertFindingsForUI(findings []doctor.Finding) []events.ConfigFinding {
	out := make([]events.ConfigFinding, 0, len(findings))
	for _, f := range findings {
		out = append(out, events.ConfigFinding{
			Level:      events.Severity(f.Level), // doctor.Level and Severity share the 0/1/2 scale
			Field:      f.Field,
			Message:    f.Message,
			Suggestion: f.Suggestion,
			Client:     f.Client,
		})
	}
	return out
}
