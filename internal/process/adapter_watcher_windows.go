//go:build windows

package process

import (
	"fmt"
	"log"
	"os"
	"strings"

	"singbox-watchdog/internal/ipnotify"
)

// VPNPILOT_ADAPTER_WATCH is the env-var rollback knob. Recognised values:
//
//	auto  (default) try event-driven, fall back to polling on failure
//	event           force event-driven, abort init if unavailable (debug)
//	poll            force polling — true byte-identical revert to pre-B81
//
// The same knob is also exposed via supervisor.adapter_watch_mode in
// config.yaml; ConfigureAdapterWatch is called from cmd/watchdog/run.go with
// the config value and that takes precedence over the env-var (which only
// fires from init()).
const envAdapterWatchMode = "VPNPILOT_ADAPTER_WATCH"

// init wires the event-driven source eagerly so simple consumers (tests,
// stand-alone tooling that imports internal/process without going through
// cmd/watchdog) get the upgraded behaviour automatically. cmd/watchdog/run.go
// re-runs the configuration through ConfigureAdapterWatch once the user's
// config.yaml is loaded — that swap is a no-op when the mode matches what
// init() already chose.
//
// Failures here are NEVER fatal: the polling default installed in
// adapter_watcher.go's package-init stays in place if the event source can
// not be brought up. We log at INFO via the stdlib logger because the project
// logger does not exist yet at init time.
func init() {
	mode := strings.ToLower(strings.TrimSpace(os.Getenv(envAdapterWatchMode)))
	if mode == "" {
		mode = "auto"
	}
	if err := configureAdapterWatch(mode, nil); err != nil {
		// Best-effort log via stdlib; ConfigureAdapterWatch will run again
		// from cmd/watchdog/run.go with the real logger once the config is
		// loaded, so any actionable message surfaces twice.
		log.Printf("ipnotify: init configure (mode=%s) failed: %v — staying on polling", mode, err)
	}
}

// configureAdapterWatch is the windows implementation of
// process.ConfigureAdapterWatch. It constructs an ipnotify.Source via
// ipnotify.New, wraps it as an AdapterSource, and atomically swaps it in via
// setDefaultAdapterSource. On error in "auto" mode the existing default
// (polling) stays in place — ipnotify.New("auto") itself swallows the event
// failure and returns a polling source, so the only error path here is the
// invalid-mode case from ipnotify.New, which surfaces to the caller.
//
// On a successful swap the PREVIOUS default source is Close()d. Without that
// the eventSource created from init() leaks its iphlpapi handle + demuxer
// goroutine when run.go re-runs ConfigureAdapterWatch with the user's config —
// the two demuxers then race for events on the process-wide rawCh and roughly
// half of every kernel notification ends up delivered to the abandoned source
// that no subscriber is listening to. We Close AFTER setDefaultAdapterSource
// so the swap is the linearisation point: any in-flight Subscribe through the
// old source completes against its still-alive state, and post-swap callers
// see the new source. Close is invoked on a best-effort basis — failures are
// logged through defaultIpnotifyLog but do not surface upstream because the
// new source is already live.
func configureAdapterWatch(mode string, logFn func(level, msg string)) error {
	if mode == "" {
		mode = "auto"
	}
	if logFn == nil {
		logFn = defaultIpnotifyLog
	}
	src, err := ipnotify.New(mode, ipnotify.LogFunc(logFn))
	if err != nil {
		return err
	}
	prev := setDefaultAdapterSource(&ipnotifyAdapterSource{inner: src})
	if prev != nil {
		if closeErr := prev.Close(); closeErr != nil {
			logFn("warn", fmt.Sprintf("previous adapter source Close failed: %v", closeErr))
		}
	}
	return nil
}

// defaultIpnotifyLog is the LogFunc handed to ipnotify.New during init() and
// from ConfigureAdapterWatch when called before the project logger exists.
// stderr is fine — the watchdog redirects stderr to its log file early in
// runtime, and init() output naturally lands there. Once cmd/watchdog/run.go
// swaps the logger in, future ipnotify diagnostics ride the project logger
// instead (B81 follow-up — when ConfigureAdapterWatch grows a LogFunc arg).
func defaultIpnotifyLog(level, msg string) {
	fmt.Fprintf(os.Stderr, "%s: %s\n", level, msg)
}
