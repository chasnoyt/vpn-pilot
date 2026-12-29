package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"singbox-watchdog/internal/ciscologin"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/i18n"
)

// usage is printed on -h / --help / unknown subcommand. Kept minimal because
// the README has the long version.
const usage = `watchdog — Windows VPN routing supervisor

usage:
  watchdog [--config <path>] [--headless] [--no-doctor]   # (default) run routing supervisor
  watchdog stop [--pid <n,...>] [--timeout <dur>]         # gracefully stop a running watchdog (exit 0 → WT closes tab)
  watchdog recover [--config <path>] [--dry-run]          # undo residue of a crashed session (B26: adapters, lock, stale TUN routes)
  watchdog init [--config <path>] [--force]               # write the first-start default config without the TUI
  watchdog check [--config <path>] [--service]            # pre-flight doctor; --service adds the LocalSystem trust check (exit 1 = do not run)
  watchdog version                                        # version, commit, Go toolchain, pinned sing-box
  watchdog cisco-login <command> [flags]                  # Cisco Secure Client login for a run_by=cli client (docs/cisco-login.md)
  watchdog -h | --help

language:
  watchdog --lang <en|ru> [command] [flags]
  VPN_PILOT_LANG sets the default for this environment.
`

func main() {
	defer func() {
		if r := recover(); r != nil {
			msg := fmt.Sprintf("panic: %v\n%s", r, debug.Stack())
			fmt.Fprintln(os.Stderr, msg)
			appendCrashLog(msg)
			os.Exit(2)
		}
	}()

	language, args, err := splitLanguageFlag(os.Args[1:])
	if err == nil {
		err = i18n.Configure(language)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	sub, rest := splitSubcommand(args)
	switch sub {
	case "", "run":
		// Pass the resolved language through Windows Terminal even when the
		// preference came from the environment of an already-running tab.
		relaunchArgs := append([]string{"--lang=" + i18n.Language()}, args...)
		relaunched, err := maybeRelaunchInteractiveTUI(relaunchArgs)
		if err != nil {
			reportFatal(err)
			os.Exit(1)
		}
		if relaunched {
			return
		}
		if err := runCmd(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				// flag.FlagSet already printed usage; exit cleanly.
				return
			}
			reportFatal(err)
			os.Exit(1)
		}
	case "stop":
		if err := stopCmd(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return
			}
			reportFatal(err)
			os.Exit(1)
		}
	case "recover":
		if err := recoverCmd(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return
			}
			reportFatal(err)
			os.Exit(1)
		}
	case "init":
		if err := initCmd(rest, os.Stdout); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return
			}
			reportFatal(err)
			os.Exit(1)
		}
	case "check":
		if err := checkCmd(rest, os.Stdout); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return
			}
			if errors.Is(err, errCheckFailed) {
				// The findings are already printed; a crash-log entry would
				// only record that a check said no.
				os.Exit(1)
			}
			reportFatal(err)
			os.Exit(1)
		}
	case "version", "--version", "-v":
		versionCmd(os.Stdout)
	case "cisco-login":
		// Same code as bin/cisco-login.exe; the prefix lets its detached
		// worker be started through this binary again.
		os.Exit(ciscologin.Main([]string{"cisco-login"}, rest, os.Stdout, os.Stderr))
	case "-h", "--help", "help":
		fmt.Print(usage)
	default:
		fmt.Fprintln(os.Stderr, "unknown subcommand:", sub)
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
}

// appendCrashLog appends a timestamped entry to watchdog-crash.log in the
// working directory. Best-effort: silently ignored if the file cannot be opened.
func appendCrashLog(msg string) {
	f, err := os.OpenFile("watchdog-crash.log", os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s  %s\n", time.Now().Format(time.RFC3339), msg)
}

// reportFatal prints a fatal error to stderr and writes it to the crash log.
// When the error chain contains a *config.Error, the user-friendly multi-line
// "What/Why/How to fix" form is used so first-time users can act on the
// message without grepping logs.
func reportFatal(err error) {
	if ce := config.AsError(err); ce != nil {
		body := ce.FormatMultiline()
		fmt.Fprintln(os.Stderr, "fatal:")
		fmt.Fprintln(os.Stderr, body)
		appendCrashLog("fatal:\n" + body)
		return
	}
	fmt.Fprintln(os.Stderr, "fatal:", err)
	appendCrashLog("fatal: " + err.Error())
}

// splitLanguageFlag accepts a global option before the command and its flags.
func splitLanguageFlag(args []string) (value string, rest []string, err error) {
	if len(args) == 0 {
		return "", args, nil
	}
	switch {
	case args[0] == "--lang" || args[0] == "-lang":
		if len(args) == 1 || strings.HasPrefix(args[1], "-") || strings.TrimSpace(args[1]) == "" {
			return "", nil, errors.New("--lang requires en or ru")
		}
		return args[1], args[2:], nil
	case strings.HasPrefix(args[0], "--lang=") || strings.HasPrefix(args[0], "-lang="):
		_, value, _ := strings.Cut(args[0], "=")
		if strings.TrimSpace(value) == "" {
			return "", nil, errors.New("--lang requires en or ru")
		}
		return value, args[1:], nil
	default:
		return "", args, nil
	}
}

// splitSubcommand separates a leading non-flag token (the subcommand) from the
// rest of the args. "watchdog --config foo" keeps "" as the subcommand and the
// whole arg list as rest; "watchdog run --config foo" returns "run" and the
// remaining flags.
func splitSubcommand(args []string) (string, []string) {
	if len(args) == 0 {
		return "", args
	}
	first := args[0]
	if len(first) == 0 || first[0] == '-' {
		return "", args
	}
	return first, args[1:]
}
