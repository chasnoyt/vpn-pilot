package main

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/singboxpin"
)

// bundledSingBoxVersion is the sing-box release the bootstrap installs. It
// comes from the shared pin (internal/singboxpin/pin.json) that
// scripts/fetch-singbox.ps1 and the release packager read too, so the three
// can no longer disagree about which build is "the" sing-box (B125).
var bundledSingBoxVersion = singboxpin.Version()

// maxSingBoxExeBytes caps what extraction will write for sing-box.exe. The
// pinned 1.11.15 binary is ~33 MB; the cap only exists so a malformed archive
// cannot fill the disk before the hash check rejects it.
const maxSingBoxExeBytes = 256 << 20

var (
	bundledSingBoxHTTPClient = &http.Client{Timeout: 5 * time.Minute}
	installBundledSingBoxFn  = installBundledSingBox
	fileExistsFn             = fileExists
)

// errSingBoxIntegrity marks a download or extraction whose bytes do not match
// the pin. It is a security signal, not a network hiccup, and is logged as
// such.
var errSingBoxIntegrity = errors.New("sing-box integrity check failed")

// ensureBundledSingBox makes the interactive first-run path self-contained:
// when config points at the bundled layout and the binary is absent, fetch the
// pinned sing-box release before doctor/orchestrator start. Custom paths and
// service/headless mode stay explicit.
func ensureBundledSingBox(cfg *config.Config, headless bool, log zerolog.Logger, bus *events.Bus) {
	if headless || cfg.SingBox.Path == "" || !config.IsBundledSingBoxPath(cfg.SingBox.Path) {
		return
	}
	installReason := bundledSingBoxInstallReason(cfg.SingBox.Path)
	if installReason == "" {
		return
	}

	logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("bundled sing-box %s; downloading v%s", installReason, bundledSingBoxVersion))
	if err := installBundledSingBoxFn(context.Background(), cfg.SingBox.Path); err != nil {
		if errors.Is(err, errSingBoxIntegrity) {
			logger.Forward(log, bus, events.LvlError, events.SrcSupervisor, "",
				fmt.Sprintf("bundled sing-box NOT installed: %v — the download does not match the pinned hash; nothing was replaced. Retry on a trusted network or run scripts\\fetch-singbox.ps1", err))
			return
		}
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("could not download bundled sing-box: %v", err))
		return
	}
	if !fileExistsFn(cfg.SingBox.Path) {
		logger.Forward(log, bus, events.LvlWarn, events.SrcSupervisor, "",
			fmt.Sprintf("download completed but sing-box binary is still missing at %q", cfg.SingBox.Path))
		return
	}
	logger.Forward(log, bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("installed bundled sing-box v%s at %q (SHA-256 verified)", bundledSingBoxVersion, cfg.SingBox.Path))
}

func fileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func bundledSingBoxInstallReason(destExe string) string {
	if !fileExistsFn(destExe) {
		return "not found"
	}
	version, ok := bundledSingBoxInstalledVersion(destExe)
	if !ok || version == bundledSingBoxVersion {
		return ""
	}
	return fmt.Sprintf("v%s installed; upgrading", version)
}

func bundledSingBoxInstalledVersion(destExe string) (string, bool) {
	data, err := os.ReadFile(filepath.Join(filepath.Dir(destExe), "VERSION"))
	if err != nil {
		return "", false
	}
	version := strings.TrimSpace(string(data))
	return version, version != ""
}

func installBundledSingBox(ctx context.Context, destExe string) error {
	pin := singboxpin.Current()
	asset, ok := pin.For(runtime.GOOS, runtime.GOARCH)
	if !ok {
		// No pin means no way to tell the real binary from a substituted one;
		// an unverified install is exactly what B125 removed.
		return fmt.Errorf("no pinned sing-box build for %s/%s; install it manually and set singbox.path", runtime.GOOS, runtime.GOARCH)
	}
	return installPinnedSingBox(ctx, pin.Version, asset, pin.URL(asset), destExe)
}

// installPinnedSingBox downloads one pinned archive and installs sing-box.exe
// from it. The order is the safety story:
//
//  1. the archive is read with the pinned size as a hard ceiling and its
//     SHA-256 is compared BEFORE the zip is opened;
//  2. sing-box.exe is extracted into a staging directory next to destExe
//     (same volume) and its own pinned hash is checked;
//  3. only then is it renamed over destExe — a rename on one NTFS volume is
//     atomic, so an interrupted install leaves the previous binary (or none),
//     never a truncated one;
//  4. VERSION is written last, the same way. A crash between 3 and 4 leaves
//     the new binary with the old VERSION, which only costs a re-download.
//
// Any failure removes the staging directory and leaves destExe untouched.
func installPinnedSingBox(ctx context.Context, version string, asset singboxpin.Asset, url, destExe string) error {
	destDir := filepath.Dir(destExe)
	if err := os.MkdirAll(destDir, 0o755); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(destDir, ".sing-box-install-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(staging)

	zipPath := filepath.Join(staging, asset.Archive)
	if err := downloadPinnedArchive(ctx, url, asset, zipPath); err != nil {
		return err
	}
	stagedExe := filepath.Join(staging, "sing-box.exe")
	if err := extractVerifiedExe(zipPath, stagedExe, asset.ExeSHA256); err != nil {
		return err
	}
	if err := os.Rename(stagedExe, destExe); err != nil {
		return fmt.Errorf("replace %s: %w", destExe, err)
	}
	stagedVersion := filepath.Join(staging, "VERSION")
	if err := os.WriteFile(stagedVersion, []byte(version), 0o644); err != nil {
		return err
	}
	return os.Rename(stagedVersion, filepath.Join(destDir, "VERSION"))
}

func downloadPinnedArchive(ctx context.Context, url string, asset singboxpin.Asset, zipPath string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := bundledSingBoxHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download %s: %s", url, resp.Status)
	}
	if resp.ContentLength > 0 && resp.ContentLength != asset.ArchiveSize {
		return fmt.Errorf("%w: %s is %d bytes, pin says %d", errSingBoxIntegrity, asset.Archive, resp.ContentLength, asset.ArchiveSize)
	}

	f, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	h := sha256.New()
	// One byte past the pinned size is enough to prove the body is too long.
	n, copyErr := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, asset.ArchiveSize+1))
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n != asset.ArchiveSize {
		return fmt.Errorf("%w: %s: got %d bytes, pin says %d", errSingBoxIntegrity, asset.Archive, n, asset.ArchiveSize)
	}
	if got := strings.ToUpper(hex.EncodeToString(h.Sum(nil))); got != asset.ArchiveSHA256 {
		return fmt.Errorf("%w: %s SHA-256 %s, pin says %s", errSingBoxIntegrity, asset.Archive, got, asset.ArchiveSHA256)
	}
	return nil
}

// extractVerifiedExe writes the archive's sing-box.exe to dst and fails
// unless its SHA-256 equals wantSHA256 (upper-case hex). On failure dst is
// removed.
func extractVerifiedExe(zipPath, dst, wantSHA256 string) (err error) {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	var exe *zip.File
	for _, f := range zr.File {
		if filepath.Base(f.Name) == "sing-box.exe" {
			exe = f
			break
		}
	}
	if exe == nil {
		return fmt.Errorf("archive layout unexpected: sing-box.exe not found")
	}
	if exe.UncompressedSize64 > maxSingBoxExeBytes {
		return fmt.Errorf("%w: sing-box.exe claims %d bytes", errSingBoxIntegrity, exe.UncompressedSize64)
	}
	src, err := exe.Open()
	if err != nil {
		return err
	}
	defer src.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = os.Remove(dst)
		}
	}()
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, h), io.LimitReader(src, maxSingBoxExeBytes+1))
	syncErr := out.Sync()
	closeErr := out.Close()
	switch {
	case copyErr != nil:
		return copyErr
	case syncErr != nil:
		return syncErr
	case closeErr != nil:
		return closeErr
	case n > maxSingBoxExeBytes:
		return fmt.Errorf("%w: sing-box.exe is larger than %d bytes", errSingBoxIntegrity, maxSingBoxExeBytes)
	}
	if got := strings.ToUpper(hex.EncodeToString(h.Sum(nil))); got != wantSHA256 {
		return fmt.Errorf("%w: sing-box.exe SHA-256 %s, pin says %s", errSingBoxIntegrity, got, wantSHA256)
	}
	return nil
}
