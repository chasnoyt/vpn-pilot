package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"singbox-watchdog/internal/buildinfo"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/doctor"
	"singbox-watchdog/internal/singboxpin"
	"singbox-watchdog/internal/svctrust"
	"singbox-watchdog/internal/wizard"
)

// versionCmd prints the binary's identity: product version, build, commit,
// Go toolchain, and the sing-box build it pins. The release smoke test and
// bug reports both start from this line.
func versionCmd(out io.Writer) {
	fmt.Fprintln(out, buildinfo.Describe())
	fmt.Fprintf(out, "sing-box pin v%s\n", singboxpin.Version())
}

// initCmd writes the first-start default config without the TUI: auto mode,
// bundled sing-box, routing.default direct, no clients. It is the unattended
// counterpart of the first-start screen — for a service install and for the
// release smoke test, which must generate a config from the unpacked archive
// alone.
func initCmd(args []string, out io.Writer) error {
	fset := flag.NewFlagSet("init", flag.ContinueOnError)
	fset.SetOutput(out)
	cfgPath := fset.String("config", "./config.yaml", "where to write the config")
	force := fset.Bool("force", false, "overwrite an existing config (a timestamped backup is kept)")
	if err := fset.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*cfgPath); err == nil && !*force {
		return fmt.Errorf("%s already exists; pass --force to replace it (a backup is kept)", *cfgPath)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	cfg := firstRunConfig()
	normalizeFirstStartConfig(cfg)
	backup, err := wizard.Save(cfg, *cfgPath)
	if err != nil {
		return fmt.Errorf("write %s: %w", *cfgPath, err)
	}
	// Prove the file we wrote is one the watchdog accepts, not just bytes.
	if _, _, err := config.Load(*cfgPath); err != nil {
		return fmt.Errorf("the generated config does not load: %w", err)
	}
	abs, _ := filepath.Abs(*cfgPath)
	fmt.Fprintf(out, "wrote %s\n", abs)
	if backup != "" {
		fmt.Fprintf(out, "previous config kept as %s\n", backup)
	}
	fmt.Fprintf(out, "sing-box: %s\n", cfg.SingBox.Path)
	return nil
}

// checkCmd runs the pre-flight doctor against a config and, with --service,
// the service trust check (B118): nothing the LocalSystem service executes or
// reads its instructions from may be writable by a non-administrator.
// Exit status 1 means "do not run this": doctor errors or trust findings.
func checkCmd(args []string, out io.Writer) error {
	fset := flag.NewFlagSet("check", flag.ContinueOnError)
	fset.SetOutput(out)
	cfgPath := fset.String("config", "./config.yaml", "config to check")
	service := fset.Bool("service", false, "also require the service trust boundary (admin-only writable binaries and config)")
	if err := fset.Parse(args); err != nil {
		return err
	}
	cfg, warnings, err := config.Load(*cfgPath)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	for _, w := range warnings {
		fmt.Fprintf(out, "WARN  config: %s\n", w)
	}
	problems := 0
	findings := doctor.Run(cfg, doctor.LiveSystem(), cfg.DefaultProfile)
	for _, f := range findings {
		fmt.Fprintln(out, formatFinding(f))
	}
	if doctor.HasErrors(findings) {
		problems++
	}
	if *service {
		trust := serviceTrustFindings(cfg, *cfgPath)
		for _, line := range svctrust.Summarize(trust, 4) {
			fmt.Fprintf(out, "ERROR service-trust: %s\n", line)
		}
		if len(trust) > 0 {
			fmt.Fprintln(out, "  -> install into an admin-only location (e.g. C:\\Program Files\\vpn-pilot) or run scripts\\install-service.ps1 -SecureAcl")
			problems++
		}
	}
	if problems > 0 {
		return errCheckFailed
	}
	fmt.Fprintln(out, "check: OK")
	return nil
}

var errCheckFailed = errors.New("check failed")

// serviceTrustFindings evaluates everything the service would execute for
// cfg, starting with this very binary.
func serviceTrustFindings(cfg *config.Config, cfgPath string) []svctrust.Finding {
	exe, err := os.Executable()
	if err != nil {
		exe = ""
	}
	return svctrust.New().Check(svctrust.TargetsForConfig(cfg, cfgPath, exe))
}
