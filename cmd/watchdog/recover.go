package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/journal"
	"singbox-watchdog/internal/recovery"
	"singbox-watchdog/internal/wintunguard"
)

// recoverCmd implements `watchdog recover` (B26 + B33): undo OS mutations a
// crashed session never released. Designed to run standalone — from an
// elevated shell after a BSOD, or from the ONSTART scheduled task
// (scripts/install-recovery-task.ps1) at boot, before any watchdog starts.
func recoverCmd(args []string) error {
	fset := flag.NewFlagSet("recover", flag.ContinueOnError)
	fset.SetOutput(os.Stdout)
	cfgPath := fset.String("config", "./config.yaml", "path to config YAML (source of the sing-box TUN name for the stale-TUN sweep)")
	dryRun := fset.Bool("dry-run", false, "print planned actions without mutating anything")
	if err := fset.Parse(args); err != nil {
		return err
	}

	// The TUN sweep needs the configured interface name; a missing or
	// broken config only narrows recovery to the journal + lock sweeps.
	tunIface := ""
	if cfg, _, err := config.Load(*cfgPath); err == nil && cfg != nil {
		if cfg.SingBox.ConfigMode == config.SingBoxConfigModeAuto {
			tunIface = cfg.SingBox.TUNInterface
		}
	} else if err != nil {
		fmt.Fprintf(os.Stderr, "recover: config not loaded (%v) — running journal + lock sweep only\n", err)
	}

	rec := recovery.New(func(level, msg string) {
		fmt.Fprintf(os.Stderr, "%s: %s\n", level, msg)
	}, recovery.Options{
		JournalPath: journal.DefaultPath(),
		LockPath:    wintunguard.DefaultLockPath(),
		TUNIface:    tunIface,
		DryRun:      *dryRun,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	rep, err := rec.Run(ctx)
	if err != nil {
		return err
	}
	if len(rep.Actions) == 0 {
		fmt.Println("recover: nothing to do — no residue found")
		return nil
	}
	for _, a := range rep.Actions {
		state := "done"
		if !a.Done {
			state = "skipped"
			if *dryRun {
				state = "planned"
			}
		}
		fmt.Printf("recover: [%s] %s %q — %s\n", state, a.Kind, a.Target, a.Note)
	}
	return nil
}
