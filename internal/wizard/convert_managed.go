package wizard

import (
	"errors"
	"fmt"
	"io/fs"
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
	// Format outputs '...-04-05.123' — we swap the '.' for '-' so the final
	// name stays colon- and dot-free for all Windows FS rules. The timestamp
	// alone is not unique, so writeNewBackup never overwrites an earlier backup.
	stamp := strings.Replace(time.Now().UTC().Format("2006-01-02-15-04-05.000"), ".", "-", 1)
	backupPath, err := writeNewBackup(jsonPath+".manual.bak."+stamp, raw)
	if err != nil {
		return "", warns, fmt.Errorf("write backup: %w", err)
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

// maxBackupSuffix bounds the search for a free backup name.
const maxBackupSuffix = 1000

// writeNewBackup writes data to path, or to path-2, path-3, … when the name is
// taken, and returns the path used. It never overwrites an existing file.
func writeNewBackup(path string, data []byte) (string, error) {
	for n := 1; n <= maxBackupSuffix; n++ {
		candidate := path
		if n > 1 {
			candidate = fmt.Sprintf("%s-%d", path, n)
		}
		f, err := os.OpenFile(candidate, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, writeErr := f.Write(data)
		if err := errors.Join(writeErr, f.Close()); err != nil {
			_ = os.Remove(candidate)
			return "", err
		}
		return candidate, nil
	}
	return "", fmt.Errorf("%s: no free backup name", path)
}
