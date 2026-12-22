package discover

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
)

func TestBinaryCatalogScansOnceAndReturnsIndependentSnapshots(t *testing.T) {
	var scans atomic.Int32
	catalog := binaryCatalog{scan: func() map[string]Binary {
		scans.Add(1)
		return map[string]Binary{
			BinKaring:  {Kind: BinKaring, Path: `C:\VPN\karing.exe`},
			BinOpenVPN: {Kind: BinOpenVPN}, // A missing install is cached too.
		}
	}}

	const readers = 8 // UI startup and wizard discovery can overlap.
	results := make([]map[string]Binary, readers)
	var wg sync.WaitGroup
	for i := range results {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = catalog.snapshot()
		}()
	}
	wg.Wait()
	if got := scans.Load(); got != 1 {
		t.Fatalf("installation scan count = %d, want 1", got)
	}

	delete(results[0], BinOpenVPN)
	results[0][BinKaring] = Binary{Kind: BinKaring, Path: "changed.exe"}
	again := catalog.snapshot()
	if again[BinKaring].Path != `C:\VPN\karing.exe` {
		t.Fatalf("caller changed cached binary: %+v", again[BinKaring])
	}
	if _, ok := again[BinOpenVPN]; !ok {
		t.Fatal("missing install disappeared from cached catalog")
	}
	if got := scans.Load(); got != 1 {
		t.Fatalf("later snapshot rescanned programs: %d calls", got)
	}
}

func TestFileExists(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "x.exe")
	if err := os.WriteFile(file, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !fileExists(file) {
		t.Fatal("expected existing file to be found")
	}
	if fileExists(filepath.Join(dir, "nope")) {
		t.Fatal("missing file should not exist")
	}
	if fileExists(dir) {
		t.Fatal("directory should not count as file")
	}
}

func TestFindBinaries_EnvFallbackHit(t *testing.T) {
	disableExternalBinaryDiscovery(t)

	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "sing-box.exe")
	if err := os.WriteFile(fakeBin, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}

	orig := binaryHints[BinSingBox]
	binaryHints[BinSingBox] = binaryHint{
		Kind:     BinSingBox,
		ExeNames: []string{"sing-box.exe"},
		EnvPaths: []envCandidate{envPath("TEST_BIN_DIR", "sing-box.exe")},
	}
	t.Cleanup(func() { binaryHints[BinSingBox] = orig })

	envLookupFn = func(name string) string {
		if name == "TEST_BIN_DIR" {
			return dir
		}
		return ""
	}

	bins := FindBinaries()
	if bins[BinSingBox].Path != fakeBin {
		t.Fatalf("sing-box not found through env fallback: %+v", bins[BinSingBox])
	}
}

func TestFindBinaries_PathFallback(t *testing.T) {
	disableExternalBinaryDiscovery(t)

	pathLookupFn = func(name string) (string, error) {
		if name == "karing.exe" {
			return `C:\some\karing.exe`, nil
		}
		return "", errors.New("not found")
	}

	bins := FindBinaries()
	if bins[BinKaring].Path != `C:\some\karing.exe` {
		t.Fatalf("PATH fallback did not kick in: %+v", bins[BinKaring])
	}
}

func TestFindBinaries_RegistryFallback(t *testing.T) {
	disableExternalBinaryDiscovery(t)

	dir := t.TempDir()
	fakeBin := filepath.Join(dir, "karing.exe")
	if err := os.WriteFile(fakeBin, []byte("stub"), 0o644); err != nil {
		t.Fatal(err)
	}
	registryBinaryPathsFn = func(map[string]binaryHint) map[string][]string {
		return map[string][]string{BinKaring: {fakeBin}}
	}

	bins := FindBinaries()
	if bins[BinKaring].Path != fakeBin {
		t.Fatalf("registry fallback did not kick in: %+v", bins[BinKaring])
	}
}

func TestFindBinaries_NotFound(t *testing.T) {
	disableExternalBinaryDiscovery(t)

	bins := FindBinaries()
	b, ok := bins[BinOpenVPN]
	if !ok {
		t.Fatal("entry should exist even when not found")
	}
	if b.Path != "" {
		t.Fatalf("expected empty path, got %q", b.Path)
	}
}

func TestFindBinary_UnknownKind(t *testing.T) {
	b := FindBinary("no-such-kind")
	if b.Path != "" {
		t.Fatalf("want empty, got %+v", b)
	}
}

func TestRegistryRowsToPaths_AppPathsAndUninstall(t *testing.T) {
	rows := []registryBinaryRow{
		{Source: "app_paths", Exe: "karing.exe", Path: `C:\Apps\Karing\karing.exe`},
		{Source: "app_paths", Exe: "Hiddify.exe", Path: `C:\Apps\Hiddify\Hiddify.exe`},
		{Source: "uninstall", DisplayName: "OpenVPN 2.6", InstallLocation: `C:\OpenVPN`},
		{Source: "uninstall", DisplayName: "Throne", InstallLocation: `C:\Throne`},
		{Source: "uninstall", DisplayName: "Happ - Proxy Utility 2.6.0(525)", InstallLocation: `C:\Program Files\FlyFrogLLC\Happ`},
		{Source: "uninstall", DisplayName: "Cisco Secure Client", DisplayIcon: `"C:\Cisco\vpncli.exe",0`},
	}

	paths := registryRowsToPaths(rows, binaryHints)

	if got := paths[BinKaring]; len(got) != 1 || got[0] != `C:\Apps\Karing\karing.exe` {
		t.Fatalf("karing app path not mapped: %+v", got)
	}
	if got := paths[BinOpenVPN]; len(got) == 0 || got[0] != filepath.Join(`C:\OpenVPN`, "openvpn.exe") {
		t.Fatalf("openvpn install location not expanded: %+v", got)
	}
	if got := paths[BinHiddify]; len(got) != 1 || got[0] != `C:\Apps\Hiddify\Hiddify.exe` {
		t.Fatalf("hiddify app path not mapped: %+v", got)
	}
	if got := paths[BinThrone]; len(got) == 0 || got[0] != filepath.Join(`C:\Throne`, "Throne.exe") {
		t.Fatalf("throne install location not expanded: %+v", got)
	}
	if got := paths[BinHapp]; len(got) == 0 || got[0] != filepath.Join(`C:\Program Files\FlyFrogLLC\Happ`, "Happ.exe") {
		t.Fatalf("happ install location not expanded: %+v", got)
	}
	if got := paths[BinAnyConnect]; len(got) != 1 || got[0] != `C:\Cisco\vpncli.exe` {
		t.Fatalf("anyconnect display icon not parsed: %+v", got)
	}
}

func TestRegistryRowsToPaths_RejectsInstallerArtifactDisplayIcon(t *testing.T) {
	// Regression: AmneziaVPN's Qt-installer uninstall entry has
	// DisplayIcon = maintenancetool.exe; pre-fix that surfaced as
	// "binary maintenancetool.exe" on machines where the actual GUI exe
	// was already deleted. The uninstaller must not become a candidate;
	// InstallLocation-joined ExeNames must survive.
	rows := []registryBinaryRow{
		{
			Source:          "uninstall",
			DisplayName:     "AmneziaVPN",
			DisplayIcon:     `C:\Program Files\AmneziaVPN\maintenancetool.exe`,
			InstallLocation: `C:\Program Files\AmneziaVPN`,
		},
	}

	paths := registryRowsToPaths(rows, binaryHints)

	got := paths[BinAmneziaWG]
	if len(got) == 0 {
		t.Fatalf("install-location candidates lost: %+v", paths)
	}
	for _, p := range got {
		if isInstallerArtifact(p) {
			t.Fatalf("installer artifact leaked as binary candidate: %+v", got)
		}
	}
	want := filepath.Join(`C:\Program Files\AmneziaVPN`, "AmneziaVPN.exe")
	found := false
	for _, p := range got {
		if p == want {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("GUI exe candidate missing, got %+v, want to contain %q", got, want)
	}
}

func TestIsInstallerArtifact(t *testing.T) {
	cases := []struct {
		path string
		want bool
	}{
		{`C:\Program Files\AmneziaVPN\maintenancetool.exe`, true},
		{`C:\Apps\Foo\unins000.exe`, true},
		{`C:\Apps\Foo\Uninstall.exe`, true},
		{`C:\Apps\Foo\uninstaller.exe`, true},
		{`C:\Apps\Foo\uninst.exe`, true},
		{`C:\Program Files\AmneziaVPN\AmneziaVPN.exe`, false},
		{`C:\Cisco\vpncli.exe`, false},
		{`C:\OpenVPN\bin\openvpn.exe`, false},
	}
	for _, c := range cases {
		if got := isInstallerArtifact(c.path); got != c.want {
			t.Errorf("isInstallerArtifact(%q) = %v, want %v", c.path, got, c.want)
		}
	}
}

func disableExternalBinaryDiscovery(t *testing.T) {
	t.Helper()

	origLP := pathLookupFn
	origRegistry := registryBinaryPathsFn
	origEnv := envLookupFn

	pathLookupFn = func(string) (string, error) { return "", errors.New("not found") }
	registryBinaryPathsFn = nil
	envLookupFn = func(string) string { return "" }

	t.Cleanup(func() {
		pathLookupFn = origLP
		registryBinaryPathsFn = origRegistry
		envLookupFn = origEnv
	})
}
