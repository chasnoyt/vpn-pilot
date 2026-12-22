package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/singboxpin"
)

func TestEnsureBundledSingBoxInstallsMissingInteractiveBinary(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "sing-box", "sing-box.exe")
	restoreCandidates := config.SetBundledCandidatesForTest(func() []string { return []string{dest} })
	defer restoreCandidates()

	oldInstall := installBundledSingBoxFn
	defer func() { installBundledSingBoxFn = oldInstall }()

	called := false
	installBundledSingBoxFn = func(_ context.Context, gotDest string) error {
		called = true
		if gotDest != dest {
			t.Fatalf("install destination = %q, want %q", gotDest, dest)
		}
		if err := os.MkdirAll(filepath.Dir(gotDest), 0o755); err != nil {
			t.Fatal(err)
		}
		return os.WriteFile(gotDest, []byte("fake exe"), 0o644)
	}

	cfg := &config.Config{SingBox: config.SingBox{Path: dest}}
	ensureBundledSingBox(cfg, false, zerolog.Nop(), events.NewBus())

	if !called {
		t.Fatal("expected bundled sing-box installer to be called")
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatalf("expected installed binary at %q: %v", dest, err)
	}
}

func TestEnsureBundledSingBoxSkipsHeadless(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "sing-box", "sing-box.exe")
	restoreCandidates := config.SetBundledCandidatesForTest(func() []string { return []string{dest} })
	defer restoreCandidates()

	oldInstall := installBundledSingBoxFn
	defer func() { installBundledSingBoxFn = oldInstall }()
	installBundledSingBoxFn = func(context.Context, string) error {
		t.Fatal("installer should not run in headless mode")
		return nil
	}

	cfg := &config.Config{SingBox: config.SingBox{Path: dest}}
	ensureBundledSingBox(cfg, true, zerolog.Nop(), events.NewBus())
}

func TestEnsureBundledSingBoxUpgradesMismatchedVersion(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "sing-box", "sing-box.exe")
	restoreCandidates := config.SetBundledCandidatesForTest(func() []string { return []string{dest} })
	defer restoreCandidates()

	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("old exe"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(dest), "VERSION"), []byte("1.10.7"), 0o644); err != nil {
		t.Fatal(err)
	}

	oldInstall := installBundledSingBoxFn
	defer func() { installBundledSingBoxFn = oldInstall }()

	called := false
	installBundledSingBoxFn = func(_ context.Context, gotDest string) error {
		called = true
		if gotDest != dest {
			t.Fatalf("install destination = %q, want %q", gotDest, dest)
		}
		return os.WriteFile(gotDest, []byte("new exe"), 0o644)
	}

	cfg := &config.Config{SingBox: config.SingBox{Path: dest}}
	ensureBundledSingBox(cfg, false, zerolog.Nop(), events.NewBus())

	if !called {
		t.Fatal("expected bundled sing-box installer to be called for mismatched VERSION")
	}
}

func TestEnsureBundledSingBoxSkipsMatchingVersion(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "sing-box", "sing-box.exe")
	restoreCandidates := config.SetBundledCandidatesForTest(func() []string { return []string{dest} })
	defer restoreCandidates()

	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("current exe"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(dest), "VERSION"), []byte(bundledSingBoxVersion), 0o644); err != nil {
		t.Fatal(err)
	}

	oldInstall := installBundledSingBoxFn
	defer func() { installBundledSingBoxFn = oldInstall }()
	installBundledSingBoxFn = func(context.Context, string) error {
		t.Fatal("installer should not run when VERSION matches pinned sing-box")
		return nil
	}

	cfg := &config.Config{SingBox: config.SingBox{Path: dest}}
	ensureBundledSingBox(cfg, false, zerolog.Nop(), events.NewBus())
}

func TestEnsureBundledSingBoxSkipsExistingBinaryWithoutVersion(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "sing-box", "sing-box.exe")
	restoreCandidates := config.SetBundledCandidatesForTest(func() []string { return []string{dest} })
	defer restoreCandidates()

	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("manual exe"), 0o644); err != nil {
		t.Fatal(err)
	}

	oldInstall := installBundledSingBoxFn
	defer func() { installBundledSingBoxFn = oldInstall }()
	installBundledSingBoxFn = func(context.Context, string) error {
		t.Fatal("installer should not overwrite an existing binary without VERSION sidecar")
		return nil
	}

	cfg := &config.Config{SingBox: config.SingBox{Path: dest}}
	ensureBundledSingBox(cfg, false, zerolog.Nop(), events.NewBus())
}

func TestEnsureBundledSingBoxSkipsCustomPath(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "custom", "sing-box.exe")
	restoreCandidates := config.SetBundledCandidatesForTest(func() []string {
		return []string{filepath.Join(t.TempDir(), "sing-box", "sing-box.exe")}
	})
	defer restoreCandidates()

	oldInstall := installBundledSingBoxFn
	defer func() { installBundledSingBoxFn = oldInstall }()
	installBundledSingBoxFn = func(context.Context, string) error {
		t.Fatal("installer should not run for a custom singbox.path")
		return nil
	}

	cfg := &config.Config{SingBox: config.SingBox{Path: custom}}
	ensureBundledSingBox(cfg, false, zerolog.Nop(), events.NewBus())
}

// pinnedArchive builds a zip holding sing-box.exe=exe and returns its bytes
// plus the Asset a pin would carry for it.
func pinnedArchive(t *testing.T, exe []byte) ([]byte, singboxpin.Asset) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	entry, err := zw.Create("sing-box-9.9.9-windows-amd64/sing-box.exe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := entry.Write(exe); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := func(b []byte) string {
		h := sha256.Sum256(b)
		return strings.ToUpper(hex.EncodeToString(h[:]))
	}
	return buf.Bytes(), singboxpin.Asset{
		Archive:       "sing-box-9.9.9-windows-amd64.zip",
		ArchiveSHA256: sum(buf.Bytes()),
		ArchiveSize:   int64(buf.Len()),
		ExeSHA256:     sum(exe),
	}
}

func serveBytes(t *testing.T, body []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/sing-box.zip"
}

// installedState returns the exe body, VERSION and every leftover entry in
// the destination directory, so a test can assert both "replaced" and "no
// staging debris".
func installedState(t *testing.T, dest string) (string, string, []string) {
	t.Helper()
	exe, _ := os.ReadFile(dest)
	version, _ := os.ReadFile(filepath.Join(filepath.Dir(dest), "VERSION"))
	entries, err := os.ReadDir(filepath.Dir(dest))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return string(exe), string(version), names
}

func seedOldInstall(t *testing.T) string {
	t.Helper()
	dest := filepath.Join(t.TempDir(), "sing-box", "sing-box.exe")
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("old exe"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(dest), "VERSION"), []byte("1.10.7"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dest
}

func TestInstallPinnedSingBoxReplacesBinaryAtomically(t *testing.T) {
	body, asset := pinnedArchive(t, []byte("new exe"))
	dest := seedOldInstall(t)

	if err := installPinnedSingBox(context.Background(), "9.9.9", asset, serveBytes(t, body), dest); err != nil {
		t.Fatalf("install: %v", err)
	}
	exe, version, names := installedState(t, dest)
	if exe != "new exe" || version != "9.9.9" {
		t.Fatalf("after install exe=%q VERSION=%q, want new exe / 9.9.9", exe, version)
	}
	if strings.Join(names, ",") != "VERSION,sing-box.exe" {
		t.Fatalf("destination holds %v, want only VERSION and sing-box.exe (staging must be removed)", names)
	}
}

func TestInstallPinnedSingBoxRejectsTamperedArchive(t *testing.T) {
	body, asset := pinnedArchive(t, []byte("new exe"))
	tampered := append([]byte(nil), body...)
	tampered[len(tampered)/2] ^= 0xFF
	dest := seedOldInstall(t)

	err := installPinnedSingBox(context.Background(), "9.9.9", asset, serveBytes(t, tampered), dest)
	if !errors.Is(err, errSingBoxIntegrity) {
		t.Fatalf("err = %v, want errSingBoxIntegrity", err)
	}
	exe, version, names := installedState(t, dest)
	if exe != "old exe" || version != "1.10.7" || len(names) != 2 {
		t.Fatalf("a rejected download must leave the old install untouched: exe=%q VERSION=%q entries=%v", exe, version, names)
	}
}

func TestInstallPinnedSingBoxRejectsWrongSize(t *testing.T) {
	body, asset := pinnedArchive(t, []byte("new exe"))
	dest := seedOldInstall(t)

	longer := append(append([]byte(nil), body...), 0)
	err := installPinnedSingBox(context.Background(), "9.9.9", asset, serveBytes(t, longer), dest)
	if !errors.Is(err, errSingBoxIntegrity) {
		t.Fatalf("oversized body: err = %v, want errSingBoxIntegrity", err)
	}
	if exe, _, _ := installedState(t, dest); exe != "old exe" {
		t.Fatalf("oversized body replaced the binary: %q", exe)
	}
}

func TestInstallPinnedSingBoxRejectsExeThatDoesNotMatchItsPin(t *testing.T) {
	body, asset := pinnedArchive(t, []byte("new exe"))
	// The archive hash is right, but the pin for the file inside is not: the
	// extracted binary must be checked on its own, not trusted via the zip.
	asset.ExeSHA256 = strings.Repeat("0", 64)
	dest := seedOldInstall(t)

	err := installPinnedSingBox(context.Background(), "9.9.9", asset, serveBytes(t, body), dest)
	if !errors.Is(err, errSingBoxIntegrity) {
		t.Fatalf("err = %v, want errSingBoxIntegrity", err)
	}
	exe, version, names := installedState(t, dest)
	if exe != "old exe" || version != "1.10.7" || len(names) != 2 {
		t.Fatalf("exe mismatch must leave the old install untouched: exe=%q VERSION=%q entries=%v", exe, version, names)
	}
}

func TestBundledSingBoxVersionComesFromThePin(t *testing.T) {
	if bundledSingBoxVersion != singboxpin.Version() {
		t.Fatalf("bundledSingBoxVersion = %q, pin says %q", bundledSingBoxVersion, singboxpin.Version())
	}
}
