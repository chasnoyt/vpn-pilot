package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain neutralises environment-dependent seams for the whole package by
// default. Without this, doctor's happy-path tests pick up the real Chrome /
// Edge / Firefox install on the dev machine (browserDoHPathsFn) or the test
// shell's elevation state (isElevatedFn, B37) and start failing. Tests
// override the seams explicitly via withBrowserPaths / stubIsElevated.
func TestMain(m *testing.M) {
	browserDoHPathsFn = func() (string, string) { return "", "" }
	isElevatedFn = func() (bool, error) { return true, nil }
	os.Exit(m.Run())
}

// withBrowserPaths swaps browserDoHPathsFn for the duration of a test. The
// returned cleanup restores the previous function — tests defer it.
func withBrowserPaths(t *testing.T, appData, localAppData string) {
	t.Helper()
	prev := browserDoHPathsFn
	browserDoHPathsFn = func() (string, string) { return appData, localAppData }
	t.Cleanup(func() { browserDoHPathsFn = prev })
}

// writeFile creates parent dirs and writes content. Fatals on I/O failure
// (test bug, not product bug).
func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func findingFor(findings []Finding, field string) (Finding, bool) {
	for _, f := range findings {
		if f.Field == field {
			return f, true
		}
	}
	return Finding{}, false
}

// --- Firefox ---

func TestCheckBrowserDoH_FirefoxModeOff_NoFinding(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	prefs := filepath.Join(appData, "Mozilla", "Firefox", "Profiles", "abc.default", "prefs.js")
	writeFile(t, prefs, `# Mozilla User Preferences
user_pref("network.trr.mode", 0);
user_pref("network.trr.uri", "https://mozilla.cloudflare-dns.com/dns-query");
`)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.firefox"); ok {
		t.Fatalf("did not expect Firefox DoH finding for mode=0: %+v", findings)
	}
}

func TestCheckBrowserDoH_FirefoxModeTwo_Warn(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	prefs := filepath.Join(appData, "Mozilla", "Firefox", "Profiles", "abc.default", "prefs.js")
	writeFile(t, prefs, `# Mozilla User Preferences
user_pref("browser.startup.homepage", "about:home");
user_pref("network.trr.mode", 2);
user_pref("network.trr.uri", "https://mozilla.cloudflare-dns.com/dns-query");
`)

	findings := checkBrowserDoH(nil, System{})
	f, ok := findingFor(findings, "browser.doh.firefox")
	if !ok {
		t.Fatalf("expected Firefox DoH finding for mode=2: %+v", findings)
	}
	if f.Level != LevelWarn {
		t.Fatalf("expected LevelWarn, got %v", f.Level)
	}
	if !strings.Contains(f.Message, "Firefox") || !strings.Contains(f.Message, "DoH enabled") {
		t.Fatalf("unexpected message: %q", f.Message)
	}
	if !strings.Contains(f.Suggestion, "force_system_resolver") {
		t.Fatalf("expected force_system_resolver hint in suggestion (B50.2), got: %q", f.Suggestion)
	}
}

func TestCheckBrowserDoH_FirefoxModeThree_Warn(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	prefs := filepath.Join(appData, "Mozilla", "Firefox", "Profiles", "abc.default", "prefs.js")
	writeFile(t, prefs, `user_pref("network.trr.mode", 3);`)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.firefox"); !ok {
		t.Fatalf("expected Firefox DoH finding for mode=3: %+v", findings)
	}
}

func TestCheckBrowserDoH_FirefoxModeFive_Warn(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	prefs := filepath.Join(appData, "Mozilla", "Firefox", "Profiles", "abc.default", "prefs.js")
	writeFile(t, prefs, `user_pref(  "network.trr.mode"  ,  5  );`)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.firefox"); !ok {
		t.Fatalf("expected Firefox DoH finding for mode=5 with whitespace: %+v", findings)
	}
}

func TestCheckBrowserDoH_FirefoxNoMozillaDir_NoFinding(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.firefox"); ok {
		t.Fatalf("did not expect Firefox finding when Mozilla dir missing: %+v", findings)
	}
}

func TestCheckBrowserDoH_FirefoxNoPrefsFile_NoFinding(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	// Profile directory exists but no prefs.js inside.
	if err := os.MkdirAll(filepath.Join(appData, "Mozilla", "Firefox", "Profiles", "abc.default"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.firefox"); ok {
		t.Fatalf("did not expect Firefox finding for empty profile: %+v", findings)
	}
}

func TestCheckBrowserDoH_FirefoxMultipleProfiles_OneEnabled_Warn(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	writeFile(t, filepath.Join(appData, "Mozilla", "Firefox", "Profiles", "off.default", "prefs.js"),
		`user_pref("network.trr.mode", 0);`)
	writeFile(t, filepath.Join(appData, "Mozilla", "Firefox", "Profiles", "on.dev", "prefs.js"),
		`user_pref("network.trr.mode", 2);`)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.firefox"); !ok {
		t.Fatalf("expected Firefox finding when at least one profile enables DoH: %+v", findings)
	}
}

func TestCheckBrowserDoH_FirefoxMissingPref_NoFinding(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	// prefs.js exists but does not mention network.trr.mode at all (default = 0).
	prefs := filepath.Join(appData, "Mozilla", "Firefox", "Profiles", "abc.default", "prefs.js")
	writeFile(t, prefs, `user_pref("browser.startup.homepage", "about:home");`)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.firefox"); ok {
		t.Fatalf("did not expect finding when network.trr.mode is absent: %+v", findings)
	}
}

// --- Chrome ---

func TestCheckBrowserDoH_ChromeModeSecure_Warn(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	state := filepath.Join(localAppData, "Google", "Chrome", "User Data", "Local State")
	writeFile(t, state, `{
		"browser": {"enabled_labs_experiments": []},
		"dns_over_https": {"mode": "secure", "templates": "https://cloudflare-dns.com/dns-query"}
	}`)

	findings := checkBrowserDoH(nil, System{})
	f, ok := findingFor(findings, "browser.doh.chrome")
	if !ok {
		t.Fatalf("expected Chrome DoH finding for mode=secure: %+v", findings)
	}
	if f.Level != LevelWarn {
		t.Fatalf("expected LevelWarn, got %v", f.Level)
	}
	if !strings.Contains(f.Message, "Chrome") {
		t.Fatalf("unexpected message: %q", f.Message)
	}
}

func TestCheckBrowserDoH_ChromeModeAutomatic_Warn(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	state := filepath.Join(localAppData, "Google", "Chrome", "User Data", "Local State")
	writeFile(t, state, `{"dns_over_https": {"mode": "automatic"}}`)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.chrome"); !ok {
		t.Fatalf("expected Chrome DoH finding for mode=automatic: %+v", findings)
	}
}

func TestCheckBrowserDoH_ChromeModeOff_NoFinding(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	state := filepath.Join(localAppData, "Google", "Chrome", "User Data", "Local State")
	writeFile(t, state, `{"dns_over_https": {"mode": "off"}}`)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.chrome"); ok {
		t.Fatalf("did not expect Chrome finding for mode=off: %+v", findings)
	}
}

func TestCheckBrowserDoH_ChromeMissingKey_NoFinding(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	state := filepath.Join(localAppData, "Google", "Chrome", "User Data", "Local State")
	writeFile(t, state, `{"browser": {"enabled_labs_experiments": []}}`)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.chrome"); ok {
		t.Fatalf("did not expect Chrome finding when dns_over_https key missing: %+v", findings)
	}
}

func TestCheckBrowserDoH_ChromeCorruptJSON_NoFinding(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	state := filepath.Join(localAppData, "Google", "Chrome", "User Data", "Local State")
	writeFile(t, state, `{"dns_over_https": {"mode": "secure", ...this is not json`)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.chrome"); ok {
		t.Fatalf("did not expect Chrome finding on corrupt JSON: %+v", findings)
	}
}

func TestCheckBrowserDoH_ChromeNoFile_NoFinding(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	findings := checkBrowserDoH(nil, System{})
	if _, ok := findingFor(findings, "browser.doh.chrome"); ok {
		t.Fatalf("did not expect Chrome finding when Local State absent: %+v", findings)
	}
}

// --- Edge ---

func TestCheckBrowserDoH_EdgeModeSecure_Warn(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	state := filepath.Join(localAppData, "Microsoft", "Edge", "User Data", "Local State")
	writeFile(t, state, `{"dns_over_https": {"mode": "secure"}}`)

	findings := checkBrowserDoH(nil, System{})
	f, ok := findingFor(findings, "browser.doh.edge")
	if !ok {
		t.Fatalf("expected Edge DoH finding: %+v", findings)
	}
	if !strings.Contains(f.Message, "Edge") {
		t.Fatalf("unexpected message: %q", f.Message)
	}
}

// --- combined / safety ---

func TestCheckBrowserDoH_AllVendors_AllWarn(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	writeFile(t, filepath.Join(appData, "Mozilla", "Firefox", "Profiles", "abc.default", "prefs.js"),
		`user_pref("network.trr.mode", 2);`)
	writeFile(t, filepath.Join(localAppData, "Google", "Chrome", "User Data", "Local State"),
		`{"dns_over_https": {"mode": "secure"}}`)
	writeFile(t, filepath.Join(localAppData, "Microsoft", "Edge", "User Data", "Local State"),
		`{"dns_over_https": {"mode": "automatic"}}`)

	findings := checkBrowserDoH(nil, System{})
	for _, field := range []string{"browser.doh.firefox", "browser.doh.chrome", "browser.doh.edge"} {
		if _, ok := findingFor(findings, field); !ok {
			t.Fatalf("expected finding %s in %+v", field, findings)
		}
	}
}

func TestCheckBrowserDoH_EmptyEnv_NoFindings(t *testing.T) {
	withBrowserPaths(t, "", "")
	findings := checkBrowserDoH(nil, System{})
	if len(findings) != 0 {
		t.Fatalf("expected no findings when env paths are empty: %+v", findings)
	}
}

func TestCheckBrowserDoH_NoBrowsersInstalled_NoFindings(t *testing.T) {
	appData := t.TempDir()
	localAppData := t.TempDir()
	withBrowserPaths(t, appData, localAppData)

	findings := checkBrowserDoH(nil, System{})
	if len(findings) != 0 {
		t.Fatalf("expected no findings on clean machine: %+v", findings)
	}
}
