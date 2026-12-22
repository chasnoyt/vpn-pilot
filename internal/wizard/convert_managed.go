package wizard

import (
	"fmt"
	"os"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/sbgen"
)

// convertManualToAuto reads the user-owned sing-box JSON at
// cfg.SingBox.Config, runs sbgen.ImportSuggest, and merges the extracted
// fragment into cfg. After a successful merge the original JSON is backed
// up as <path>.manual.bak.<RFC3339> — we don't delete it because it's the
// user's pre-existing artefact and the auto generator writes a separate
// effective_path from now on.
//
// Returns a human-readable status message, per-section warnings, and an
// error. Any error leaves cfg unchanged.
func convertManualToAuto(cfg *config.Config, sys System) (string, []string, error) {
	jsonPath := cfg.SingBox.Config
	if jsonPath == "" {
		return "", nil, fmt.Errorf("singbox.config is empty — nothing to import")
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		return "", nil, fmt.Errorf("read %s: %w", jsonPath, err)
	}

	imported, warns, err := sbgen.ImportSuggest(raw)
	if err != nil {
		return "", nil, err
	}

	// Backup only after ImportSuggest succeeded so we don't move the file
	// when the import would have left cfg inconsistent. Timestamp uses the
	// dash-only format from writer.Save (no colons — Windows forbids ':' in
	// filenames; time.RFC3339 here used to make os.WriteFile fail reliably).
	// Millisecond precision (B68 follow-up): seconds-only resolution let two
	// conversions within the same second silently overwrite each other's
	// backup. Format outputs '...-04-05.123' — we swap the '.' for '-' so
	// the final name stays colon- and dot-free for all Windows FS rules.
	stamp := strings.Replace(time.Now().UTC().Format("2006-01-02-15-04-05.000"), ".", "-", 1)
	backupPath := jsonPath + ".manual.bak." + stamp
	if err := os.WriteFile(backupPath, raw, 0o600); err != nil {
		return "", warns, fmt.Errorf("write backup %s: %w", backupPath, err)
	}

	// Merge into cfg. Imported Clients/Profiles/Routing REPLACE existing ones
	// (the user invoked Convert precisely because they want what the JSON
	// declares); SingBox.ConfigMode flips to auto; TUNInterface uses the value
	// from the JSON if present, else the default.
	cfg.SingBox.ConfigMode = config.SingBoxConfigModeAuto
	cfg.SingBox.Config = "" // auto config mode doesn't read manual JSON
	if cfg.SingBox.EffectivePath == "" {
		cfg.SingBox.EffectivePath = config.DefaultEffectivePath
	}
	if cfg.SingBox.Cleanup == "" {
		cfg.SingBox.Cleanup = config.CleanupAuto
	}
	cfg.SingBox.TUNInterface = imported.SingBox.TUNInterface
	if len(imported.Clients) > 0 {
		cfg.Clients = imported.Clients
		cfg.Profiles = imported.Profiles
		cfg.DefaultProfile = imported.DefaultProfile
	}
	cfg.Routing = imported.Routing

	msg := fmt.Sprintf("Imported %d client(s) and %d routing rule(s). Original JSON backed up to %s.",
		len(imported.Clients), len(imported.Routing.Rules), backupPath)
	return msg, warns, nil
}
