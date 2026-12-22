package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/configset"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/ui"
)

// writeConfig drops a minimal but genuinely loadable config into dir. tunIface
// is the one field the tests vary, so a swapped config is observable.
func writeConfig(t *testing.T, dir, name, tunIface string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	body := "singbox:\n  path: \"" + strings.ReplaceAll(exe, `\`, `\\`) + "\"\n  config_mode: auto\n"
	if tunIface != "" {
		body += "  tun_interface: " + tunIface + "\n"
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

// writeDerived is writeConfig plus the "# pilot-derived-from:" stamp a generator
// script leaves (indented, inside a comment block, as generated files carry it);
// the stamp is what makes a sibling join the startup menu.
func writeDerived(t *testing.T, dir, name, from string) string {
	t.Helper()
	p := writeConfig(t, dir, name, "")
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatalf("open %s: %v", p, err)
	}
	defer f.Close()
	if _, err := f.WriteString("    # pilot-derived-from: " + from + "\r\n"); err != nil {
		t.Fatalf("stamp %s: %v", p, err)
	}
	return p
}

func drainBus(t *testing.T, bus *events.Bus) <-chan events.Event {
	t.Helper()
	out := make(chan events.Event, 16)
	go func() {
		for {
			select {
			case e, ok := <-bus.Events:
				if !ok {
					return
				}
				select {
				case out <- e:
				default:
				}
			case <-bus.Logs:
			}
		}
	}()
	return out
}

func TestWatchPreflightRoutesStartupConfigSelection(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmds := events.NewCommands()
	configReady := make(chan events.CmdSelectStartupConfig, 1)
	done := watchPreflightCommands(ctx, cmds, cancel, nil, configReady)
	defer close(done)

	want := events.CmdSelectStartupConfig{Path: `D:\pilot\config.ru-exit.yaml`, Profile: "office"}
	cmds.In <- want
	select {
	case got := <-configReady:
		if got != want {
			t.Fatalf("configReady got %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("selection never reached the supervisor")
	}
}

func TestBuildStartupPickerSeedsSiblingsAndAliases(t *testing.T) {
	dir := t.TempDir()
	home := writeConfig(t, dir, "config.yaml", "")
	travel := writeDerived(t, dir, "config.travel.yaml", "config.yaml")
	local := writeDerived(t, dir, "config.travel-local.yaml", "config.travel.yaml")
	// Neither a hand-made sibling nor the shipped example joins by itself.
	writeConfig(t, dir, "config.other.yaml", "")
	writeDerived(t, dir, "config.example.yaml", "config.yaml")
	regPath := filepath.Join(dir, configset.FileName)

	bus := events.NewBus()
	drainBus(t, bus)
	picker, reg := buildStartupPicker(home, regPath, startupPickOptions{Enabled: true, Timeout: 20 * time.Second}, zerolog.Nop(), bus)
	if picker == nil {
		t.Fatal("several known configs must produce a menu")
	}
	if len(picker.Choices) != 3 {
		t.Fatalf("choices = %+v, want config.yaml and the two derived configs", picker.Choices)
	}
	aliases := map[string]string{}
	for _, c := range picker.Choices {
		aliases[c.Alias] = c.Path
	}
	if !configset.SamePath(aliases["home"], home) || !configset.SamePath(aliases["travel"], travel) || !configset.SamePath(aliases["travel-local"], local) {
		t.Fatalf("default aliases are wrong: %+v", aliases)
	}
	if _, err := os.Stat(regPath); err != nil {
		t.Fatalf("registry was not persisted: %v", err)
	}
	if len(reg.Configs) != 3 {
		t.Fatalf("registry holds %d entries, want 3", len(reg.Configs))
	}
}

// The staleness note compares a derived config with the source its marker
// names, whatever that source is; an unmarked config gets no note.
func TestFreshnessNoteFollowsTheDerivedFromMarker(t *testing.T) {
	dir := t.TempDir()
	base := writeConfig(t, dir, "config.base.yaml", "")
	derived := writeDerived(t, dir, "config.travel.yaml", "config.base.yaml")
	plain := writeConfig(t, dir, "config.yaml", "")

	old := time.Now().Add(-72 * time.Hour)
	if err := os.Chtimes(derived, old, old); err != nil {
		t.Fatal(err)
	}
	if note := freshnessNote(derived); !strings.Contains(note, "устарел на 3.0 д") || !strings.Contains(note, "config.base.yaml новее") {
		t.Fatalf("note = %q, want the age against config.base.yaml", note)
	}
	if err := os.Chtimes(base, old.Add(-time.Hour), old.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if note := freshnessNote(derived); strings.Contains(note, "устарел") {
		t.Fatalf("note = %q, want no staleness once the derived file is newer", note)
	}
	if note := freshnessNote(plain); note != "" {
		t.Fatalf("unmarked config got note %q", note)
	}
}

func TestBuildStartupPickerStaysQuietForASingleConfig(t *testing.T) {
	dir := t.TempDir()
	only := writeConfig(t, dir, "config.yaml", "")
	regPath := filepath.Join(dir, configset.FileName)
	bus := events.NewBus()
	drainBus(t, bus)

	if picker, _ := buildStartupPicker(only, regPath, startupPickOptions{Enabled: true}, zerolog.Nop(), bus); picker != nil {
		t.Fatal("a single known config must not raise a menu")
	}
	// ...unless the user explicitly asked for it (the input line is the only
	// way to register a second config).
	if picker, _ := buildStartupPicker(only, regPath, startupPickOptions{Enabled: true, Force: true}, zerolog.Nop(), bus); picker == nil {
		t.Fatal("--pick must force the menu")
	}
}

func TestSingleConfigWithSeveralProfilesOffersChoice(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, "config.yaml", "")
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.WriteString("clients:\n  proxy: {type: proxy, run_by: user, port: 1080}\nprofiles:\n  alpha: [proxy]\n  office: [proxy]\ndefault_profile: office\n")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.Close(); err != nil {
		t.Fatal(err)
	}
	bus := events.NewBus()
	picker, _ := buildStartupPicker(path, filepath.Join(dir, configset.FileName), startupPickOptions{Enabled: true}, zerolog.Nop(), bus)
	if picker == nil {
		t.Fatal("missing profile menu")
	}
	names, err := picker.Profiles(path)
	if err != nil || strings.Join(names, ",") != "office,alpha" {
		t.Fatalf("profiles %v, error %v", names, err)
	}
}

func TestBuildStartupPickerDefaultsToTheLastVerifiedConfig(t *testing.T) {
	dir := t.TempDir()
	home := writeConfig(t, dir, "config.yaml", "")
	travel := writeConfig(t, dir, "config.ru-exit.yaml", "")
	regPath := filepath.Join(dir, configset.FileName)

	reg, err := configset.Load(regPath)
	if err != nil {
		t.Fatal(err)
	}
	reg.EnsureEntry(home, "home", "")
	reg.EnsureEntry(travel, "ru-exit", "")
	reg.MarkSelected(travel)
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}

	bus := events.NewBus()
	drainBus(t, bus)

	// Selected but never verified: the countdown must not resume it.
	picker, _ := buildStartupPicker(home, regPath, startupPickOptions{Enabled: true}, zerolog.Nop(), bus)
	if picker == nil {
		t.Fatal("expected a menu")
	}
	if !configset.SamePath(picker.Default, home) {
		t.Fatalf("Default = %q, want the launch config while the last pick is unverified", picker.Default)
	}

	reg.MarkVerified(travel)
	if err := reg.Save(); err != nil {
		t.Fatal(err)
	}
	picker, _ = buildStartupPicker(home, regPath, startupPickOptions{Enabled: true}, zerolog.Nop(), bus)
	if !configset.SamePath(picker.Default, travel) {
		t.Fatalf("Default = %q, want the last verified config", picker.Default)
	}
}

func TestAdoptPickedConfigSwitchesFileAndTellsTheTUI(t *testing.T) {
	dir := t.TempDir()
	homePath := writeConfig(t, dir, "config.yaml", "")
	travelPath := writeConfig(t, dir, "config.ru-exit.yaml", "travel-tun")
	regPath := filepath.Join(dir, configset.FileName)

	home, _, err := config.Load(homePath)
	if err != nil {
		t.Fatalf("load home: %v", err)
	}
	reg, err := configset.Load(regPath)
	if err != nil {
		t.Fatal(err)
	}
	reg.EnsureEntry(homePath, "home", "")
	reg.EnsureEntry(travelPath, "ru-exit", "")

	bus := events.NewBus()
	seen := drainBus(t, bus)
	rows := map[string][]ui.ClientRow{}

	cfg, cfgPath := adoptPickedConfig(travelPath, home, homePath, zerolog.Nop(), bus, rows, reg, func(string, string) {})
	if !configset.SamePath(cfgPath, travelPath) {
		t.Fatalf("cfgPath = %q, want the picked config", cfgPath)
	}
	if cfg.SingBox.TUNInterface != "travel-tun" {
		t.Fatalf("TUNInterface = %q, want the picked config's value", cfg.SingBox.TUNInterface)
	}
	if !configset.SamePath(reg.Last.Path, travelPath) {
		t.Fatalf("registry Last = %q, want the picked config", reg.Last.Path)
	}
	if !reg.Last.VerifiedAt.IsZero() {
		t.Fatal("a fresh selection must not be marked verified before the pilot proves it")
	}

	deadline := time.After(3 * time.Second)
	var applied *events.Event
	for applied == nil {
		select {
		case e := <-seen:
			if e.Kind == events.ConfigApplied {
				ev := e
				applied = &ev
			}
		case <-deadline:
			t.Fatal("no ConfigApplied event was published for the TUI")
		}
	}
	if applied.Config == nil {
		t.Fatal("ConfigApplied carried no snapshot")
	}
	if !configset.SamePath(applied.ConfigPath, travelPath) {
		t.Fatalf("ConfigApplied.ConfigPath = %q, want the new file so editors save into it", applied.ConfigPath)
	}
}

func TestAdoptPickedConfigKeepsCurrentWhenTheFileBrokeMeanwhile(t *testing.T) {
	dir := t.TempDir()
	homePath := writeConfig(t, dir, "config.yaml", "")
	brokenPath := filepath.Join(dir, "config.broken.yaml")
	if err := os.WriteFile(brokenPath, []byte("singbox:\n  path: [1, 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	home, _, err := config.Load(homePath)
	if err != nil {
		t.Fatal(err)
	}
	bus := events.NewBus()
	drainBus(t, bus)

	cfg, cfgPath := adoptPickedConfig(brokenPath, home, homePath, zerolog.Nop(), bus, map[string][]ui.ClientRow{}, nil, func(string, string) {})
	if !configset.SamePath(cfgPath, homePath) || cfg != home {
		t.Fatalf("a config that stopped loading must not replace the running one (got %q)", cfgPath)
	}
}
