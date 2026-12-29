package configset

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// validYAML is the smallest config config.Load accepts: sing-box in auto mode
// pointed at a file that exists (the test binary stands in for sing-box.exe).
func validYAML(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	return "singbox:\n  path: \"" + strings.ReplaceAll(exe, `\`, `\\`) + "\"\n  config_mode: auto\n"
}

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	return p
}

func TestLoadMissingFileIsEmptyRegistry(t *testing.T) {
	dir := t.TempDir()
	r, err := Load(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(r.Configs) != 0 {
		t.Fatalf("expected empty registry, got %d entries", len(r.Configs))
	}
	if r.Version != 1 {
		t.Errorf("Version = %d, want 1", r.Version)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	cfgFile := writeFile(t, dir, "config.yaml", validYAML(t))

	r, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := r.Add("home", cfgFile); err != nil {
		t.Fatalf("Add: %v", err)
	}
	r.MarkSelected(cfgFile)
	if err := r.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}

	back, err := Load(path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(back.Configs) != 1 || back.Configs[0].Alias != "home" {
		t.Fatalf("round trip lost the entry: %+v", back.Configs)
	}
	if !SamePath(back.Last.Path, cfgFile) {
		t.Errorf("Last.Path = %q, want %q", back.Last.Path, cfgFile)
	}
	if back.Last.VerifiedAt.IsZero() == false {
		t.Errorf("selection must not be verified before the pilot proves it")
	}
}

func TestAddRejectsDuplicateAliasButReAliasesSamePath(t *testing.T) {
	dir := t.TempDir()
	a := writeFile(t, dir, "config.yaml", validYAML(t))
	b := writeFile(t, dir, "config.ru-exit.yaml", validYAML(t))

	r := &Registry{Version: 1, path: filepath.Join(dir, FileName)}
	if _, err := r.Add("home", a); err != nil {
		t.Fatalf("Add home: %v", err)
	}
	if _, err := r.Add("HOME", b); err == nil {
		t.Fatal("expected an alias collision (case-insensitive)")
	}
	if _, err := r.Add("travel", a); err != nil {
		t.Fatalf("re-alias same path: %v", err)
	}
	if len(r.Configs) != 1 {
		t.Fatalf("re-alias must not duplicate the entry: %+v", r.Configs)
	}
	if r.Configs[0].Alias != "travel" {
		t.Errorf("Alias = %q, want travel", r.Configs[0].Alias)
	}
}

func TestValidateAlias(t *testing.T) {
	cases := []struct {
		alias   string
		wantErr bool
	}{
		{"home", false},
		{"заграница", false},
		{"", true},
		{"   ", true},
		{strings.Repeat("x", MaxAliasRunes+1), true},
		{"a\tb", true},
		{"dir/name", true},
	}
	for _, c := range cases {
		err := ValidateAlias(c.alias)
		if (err != nil) != c.wantErr {
			t.Errorf("ValidateAlias(%q) error = %v, wantErr %v", c.alias, err, c.wantErr)
		}
	}
}

func TestValidateNameRejectsNonYAMLAndMissing(t *testing.T) {
	dir := t.TempDir()
	good := writeFile(t, dir, "config.yaml", validYAML(t))
	writeFile(t, dir, "notes.txt", "hello")

	if _, err := ValidateName("config.yaml", dir); err != nil {
		t.Errorf("relative name in base dir should resolve: %v", err)
	}
	if got, err := ValidateName(good, ""); err != nil || !SamePath(got, good) {
		t.Errorf("absolute name: got %q err %v", got, err)
	}
	for _, bad := range []string{"notes.txt", "missing.yaml", "conf*.yaml", "", "   "} {
		if _, err := ValidateName(bad, dir); err == nil {
			t.Errorf("ValidateName(%q) should fail", bad)
		}
	}
	if _, err := ValidateName(dir, ""); err == nil {
		t.Error("a directory must be rejected")
	}
}

func TestValidateBodyAcceptsValidRejectsBroken(t *testing.T) {
	dir := t.TempDir()
	good := writeFile(t, dir, "good.yaml", validYAML(t))
	broken := writeFile(t, dir, "broken.yaml", "singbox:\n  path: [1, 2\n")
	unknown := writeFile(t, dir, "unknown.yaml", validYAML(t)+"totally_unknown_key: 1\n")

	if _, err := ValidateBody(good); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if _, err := ValidateBody(broken); err == nil {
		t.Error("broken YAML must be rejected")
	}
	if _, err := ValidateBody(unknown); err == nil {
		t.Error("unknown top-level key must be rejected (strict keys, B121)")
	}
}

func TestDefaultAlias(t *testing.T) {
	cases := map[string]string{
		filepath.Join("x", "config.yaml"):         "home",
		filepath.Join("x", "config.ru-exit.yaml"): "ru-exit",
		filepath.Join("x", "office.yml"):          "office",
	}
	for path, want := range cases {
		if got := DefaultAlias(path); got != want {
			t.Errorf("DefaultAlias(%q) = %q, want %q", path, got, want)
		}
	}
}

func TestEnsureEntry_CollisionFitsAliasLimit(t *testing.T) {
	var reg Registry
	stem := strings.Repeat("я", MaxAliasRunes)
	for _, suffix := range []string{"-a", "-b", "-c"} {
		entry, added := reg.EnsureEntry(stem+suffix+".yaml", "", "")
		if !added {
			t.Fatal("distinct config not registered")
		}
		if err := ValidateAlias(entry.Alias); err != nil {
			t.Fatalf("generated alias rejected: %v", err)
		}
		if got, ok := reg.ByAlias(entry.Alias); !ok || got.Path != entry.Path {
			t.Fatal("alias does not uniquely identify its config")
		}
	}
}

func TestEnsureEntryIsIdempotentAndAvoidsAliasCollision(t *testing.T) {
	dir := t.TempDir()
	a := writeFile(t, dir, "config.yaml", validYAML(t))
	sub := filepath.Join(dir, "nested")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	b := writeFile(t, sub, "config.yaml", validYAML(t))

	r := &Registry{Version: 1, path: filepath.Join(dir, FileName)}
	if _, added := r.EnsureEntry(a, "", ""); !added {
		t.Fatal("first EnsureEntry should add")
	}
	if _, added := r.EnsureEntry(a, "", ""); added {
		t.Fatal("second EnsureEntry for the same path must not add")
	}
	if _, added := r.EnsureEntry(b, "", ""); !added {
		t.Fatal("second config should be added")
	}
	if r.Configs[0].Alias == r.Configs[1].Alias {
		t.Fatalf("aliases must stay unique, got %q twice", r.Configs[0].Alias)
	}
	if r.Configs[1].Alias != "home-2" {
		t.Errorf("collision suffix = %q, want home-2", r.Configs[1].Alias)
	}
}

func TestMarkVerifiedOnlyForCurrentSelection(t *testing.T) {
	dir := t.TempDir()
	a := writeFile(t, dir, "config.yaml", validYAML(t))
	b := writeFile(t, dir, "other.yaml", validYAML(t))

	r := &Registry{Version: 1, path: filepath.Join(dir, FileName)}
	r.MarkSelected(a)
	if r.MarkVerified(b) {
		t.Error("verifying a config that is not the current selection must fail")
	}
	if !r.MarkVerified(a) {
		t.Error("verifying the current selection must succeed")
	}
	if r.Last.VerifiedAt.IsZero() {
		t.Error("VerifiedAt not stamped")
	}
}

func TestMissingReportsGoneFiles(t *testing.T) {
	dir := t.TempDir()
	a := writeFile(t, dir, "config.yaml", validYAML(t))
	r := &Registry{Version: 1, path: filepath.Join(dir, FileName)}
	r.EnsureEntry(a, "home", "")
	r.EnsureEntry(filepath.Join(dir, "vanished.yaml"), "ghost", "")

	missing := r.Missing()
	if len(missing) != 1 || missing[0].Alias != "ghost" {
		t.Fatalf("Missing() = %+v, want only the ghost entry", missing)
	}
}
