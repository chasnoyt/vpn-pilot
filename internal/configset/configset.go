// Package configset keeps the user-facing registry of selectable config files.
//
// Routing rules in vpn-pilot are global rather than per-profile, so "travel
// mode" is a whole config file, not a profile inside one. The startup menu
// therefore picks a file — and a file name is a poor label for a mode, so each
// config carries an alias here ("home", "ru-exit") and the menu shows that.
//
// The registry also records which config was selected last and whether that
// selection proved itself after start, so an unattended restart can resume the
// last config that actually worked instead of the last one that was merely
// chosen.
//
// The file is written next to watchdog.exe (bin/configs.json) and is owned by
// the user: aliases and notes can be edited by hand.
package configset

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode"

	"singbox-watchdog/internal/config"
)

// FileName is the registry's base name; it lives next to watchdog.exe.
const FileName = "configs.json"

const (
	// MaxAliasRunes keeps an alias short enough to fit the menu column.
	MaxAliasRunes = 32
	// maxConfigBytes rejects "config" files that are obviously not configs
	// before the YAML parser is handed megabytes.
	maxConfigBytes = 4 << 20
)

// Entry is one selectable config file.
type Entry struct {
	Alias   string    `json:"alias"`
	Path    string    `json:"path"`
	Note    string    `json:"note,omitempty"`
	AddedAt time.Time `json:"added_at,omitempty"`
}

// Selection records the last chosen config and whether it survived startup.
// SelectedAt is written by the supervisor the moment the user picks, and by
// bin/start.ps1 for a --no-pick start (the config it launches). VerifiedAt is
// reserved for a proof that the start settled; nothing writes it today (the
// wrapper's background job could not outlive the TUI hand-off to Windows
// Terminal), and the unattended resume in start.ps1 does not depend on it.
type Selection struct {
	Path       string    `json:"path,omitempty"`
	SelectedAt time.Time `json:"selected_at,omitempty"`
	VerifiedAt time.Time `json:"verified_at,omitempty"`
}

// Registry is the on-disk document.
type Registry struct {
	Version int       `json:"version"`
	Configs []Entry   `json:"configs"`
	Last    Selection `json:"last"`

	path string
}

// DefaultPath returns the registry path next to the running executable, and
// falls back to the working directory when the executable path is unknown.
func DefaultPath() string {
	if exe, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(exe), FileName)
	}
	return FileName
}

// Load reads the registry. A missing file is not an error: it yields an empty
// registry bound to path, which Save will create.
func Load(path string) (*Registry, error) {
	r := &Registry{Version: 1, path: path}
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return r, nil
		}
		return r, fmt.Errorf("read %s: %w", path, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return r, nil
	}
	if err := json.Unmarshal(data, r); err != nil {
		return &Registry{Version: 1, path: path}, fmt.Errorf("parse %s: %w", path, err)
	}
	if r.Version == 0 {
		r.Version = 1
	}
	r.path = path
	for i := range r.Configs {
		r.Configs[i].Path = NormalizePath(r.Configs[i].Path)
		r.Configs[i].Alias = strings.TrimSpace(r.Configs[i].Alias)
	}
	r.Last.Path = NormalizePath(r.Last.Path)
	return r, nil
}

// Path is where this registry was loaded from / will be saved to.
func (r *Registry) Path() string { return r.path }

// SetPath rebinds the registry to another file (tests, relocation).
func (r *Registry) SetPath(p string) { r.path = p }

// Save writes the registry atomically: temp file in the same directory, then
// rename, so a crash mid-write cannot leave a truncated registry behind.
func (r *Registry) Save() error {
	if r.path == "" {
		return errors.New("configset: registry has no path")
	}
	if r.Version == 0 {
		r.Version = 1
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(r.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".configs-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, r.path); err != nil {
		os.Remove(tmpName)
		return err
	}
	return nil
}

// NormalizePath makes a path comparable: absolute, cleaned, native separators.
// It deliberately does not resolve symlinks — the user's own spelling of the
// path is what shows up in the menu.
func NormalizePath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		p = abs
	}
	return filepath.Clean(p)
}

// SamePath reports whether two paths point at the same file for registry
// purposes. Windows path comparison is case-insensitive.
func SamePath(a, b string) bool {
	a, b = NormalizePath(a), NormalizePath(b)
	if a == "" || b == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// ByPath returns the entry registered for path.
func (r *Registry) ByPath(path string) (Entry, bool) {
	for _, e := range r.Configs {
		if SamePath(e.Path, path) {
			return e, true
		}
	}
	return Entry{}, false
}

// ByAlias returns the entry registered under alias (case-insensitive).
func (r *Registry) ByAlias(alias string) (Entry, bool) {
	alias = strings.TrimSpace(alias)
	for _, e := range r.Configs {
		if strings.EqualFold(e.Alias, alias) {
			return e, true
		}
	}
	return Entry{}, false
}

// ValidateAlias enforces the label rules: something a menu row can show and a
// human can type. Uniqueness is checked by Add, which knows the registry.
func ValidateAlias(alias string) error {
	alias = strings.TrimSpace(alias)
	if alias == "" {
		return errors.New("alias is empty")
	}
	if len([]rune(alias)) > MaxAliasRunes {
		return fmt.Errorf("alias is longer than %d characters", MaxAliasRunes)
	}
	for _, r := range alias {
		if unicode.IsControl(r) {
			return errors.New("alias contains a control character")
		}
	}
	if strings.ContainsAny(alias, `/\`) {
		return errors.New("alias must not look like a path")
	}
	return nil
}

// ValidateName checks the file NAME (not its content): a config must be a YAML
// file, spelled without globs, and must exist as a regular file. base is the
// directory a relative name is resolved against (the repo root in practice).
// It returns the normalized absolute path.
func ValidateName(raw, base string) (string, error) {
	name := strings.TrimSpace(raw)
	name = strings.Trim(name, `"'`)
	if name == "" {
		return "", errors.New("path is empty")
	}
	if strings.ContainsAny(name, "*?") {
		return "", errors.New("wildcards are not allowed, name one file")
	}
	ext := strings.ToLower(filepath.Ext(name))
	if ext != ".yaml" && ext != ".yml" {
		return "", errors.New("config must be a .yaml / .yml file")
	}
	full := name
	if !filepath.IsAbs(full) && base != "" {
		full = filepath.Join(base, full)
	}
	full = NormalizePath(full)
	st, err := os.Stat(full)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("file not found: %s", full)
		}
		return "", err
	}
	if st.IsDir() {
		return "", fmt.Errorf("%s is a directory", full)
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", full)
	}
	if st.Size() > maxConfigBytes {
		return "", fmt.Errorf("%s is too large for a config (%d bytes)", full, st.Size())
	}
	return full, nil
}

// ValidateBody checks the file CONTENT by loading it through the real config
// loader, so the menu accepts exactly what the supervisor can run: unknown
// keys, broken YAML and failed validation are rejected here rather than five
// seconds later in a crash. Warnings are returned for display.
func ValidateBody(path string) ([]string, error) {
	_, warnings, err := config.Load(path)
	return warnings, err
}

// Validate runs the name check and then the body check.
func Validate(raw, base string) (string, []string, error) {
	full, err := ValidateName(raw, base)
	if err != nil {
		return "", nil, err
	}
	warnings, err := ValidateBody(full)
	if err != nil {
		return full, warnings, err
	}
	return full, warnings, nil
}

// Add registers path under alias. An already-registered path is re-aliased in
// place rather than duplicated; an alias already used by another config is
// rejected, because the menu addresses configs by alias.
func (r *Registry) Add(alias, path string) (Entry, error) {
	if err := ValidateAlias(alias); err != nil {
		return Entry{}, err
	}
	alias = strings.TrimSpace(alias)
	path = NormalizePath(path)
	if path == "" {
		return Entry{}, errors.New("path is empty")
	}
	for _, e := range r.Configs {
		if strings.EqualFold(e.Alias, alias) && !SamePath(e.Path, path) {
			return Entry{}, fmt.Errorf("alias %q is already used by %s", alias, e.Path)
		}
	}
	for i := range r.Configs {
		if SamePath(r.Configs[i].Path, path) {
			r.Configs[i].Alias = alias
			return r.Configs[i], nil
		}
	}
	e := Entry{Alias: alias, Path: path, AddedAt: time.Now()}
	r.Configs = append(r.Configs, e)
	return e, nil
}

// EnsureEntry registers path with a default alias if it is not known yet. It
// never overwrites an alias the user has already set, and it never invents an
// alias that collides with an existing one — a collision gets a numeric
// suffix so seeding can never fail and silently drop a config from the menu.
func (r *Registry) EnsureEntry(path, alias, note string) (Entry, bool) {
	path = NormalizePath(path)
	if path == "" {
		return Entry{}, false
	}
	if e, ok := r.ByPath(path); ok {
		return e, false
	}
	base := strings.TrimSpace(alias)
	if base == "" {
		base = DefaultAlias(path)
	}
	candidate := base
	for i := 2; ; i++ {
		if _, taken := r.ByAlias(candidate); !taken {
			break
		}
		suffix := fmt.Sprintf("-%d", i)
		candidate = fmt.Sprintf("%.*s%s", MaxAliasRunes-len(suffix), base, suffix)
	}
	e := Entry{Alias: candidate, Path: path, Note: note, AddedAt: time.Now()}
	r.Configs = append(r.Configs, e)
	return e, true
}

// DefaultAlias derives a label from a file name: config.yaml -> "home",
// config.ru-exit.yaml -> "ru-exit", anything else -> the distinctive middle
// part of the name.
func DefaultAlias(path string) string {
	base := filepath.Base(path)
	name := strings.TrimSuffix(strings.TrimSuffix(base, filepath.Ext(base)), ".")
	lower := strings.ToLower(name)
	switch lower {
	case "config":
		return "home"
	case "":
		return "config"
	}
	trimmed := strings.TrimPrefix(lower, "config.")
	trimmed = strings.TrimSuffix(trimmed, ".config")
	if trimmed == "" {
		trimmed = lower
	}
	if len([]rune(trimmed)) > MaxAliasRunes {
		trimmed = string([]rune(trimmed)[:MaxAliasRunes])
	}
	return trimmed
}

// MarkSelected records path as the config this start is running.
func (r *Registry) MarkSelected(path string) {
	r.Last = Selection{Path: NormalizePath(path), SelectedAt: time.Now()}
}

// MarkVerified stamps the current selection as proven, provided it still
// points at path. Called after the pilot survived its settling window.
func (r *Registry) MarkVerified(path string) bool {
	if !SamePath(r.Last.Path, path) {
		return false
	}
	r.Last.VerifiedAt = time.Now()
	return true
}

// Missing reports registered configs whose file is gone. The menu shows them
// as unavailable instead of silently dropping them, so a typo in a hand-edited
// registry is visible.
func (r *Registry) Missing() []Entry {
	var out []Entry
	for _, e := range r.Configs {
		if st, err := os.Stat(e.Path); err != nil || st.IsDir() {
			out = append(out, e)
		}
	}
	return out
}
