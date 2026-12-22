// Package singboxpin is the one place that says which sing-box build
// vpn-pilot runs and how to recognise it (B125). Everything that fetches,
// installs or ships sing-box reads the same pin.json: the watchdog's
// first-run bootstrap (embedded below), scripts/fetch-singbox.ps1 and the
// release packager (both read the file from disk). Adding a platform or
// moving the version is one edit here, not three drifting copies.
//
// Where the hashes come from. archive_sha256 must be sourced out of band,
// never from a .sha256 file next to the archive (a compromised release swaps
// both). For 1.11.15 windows-amd64 it was cross-checked on 2026-06-11 from
// three channels that agree (GitHub API asset digest, the winget-pkgs
// manifest for SagerNet.sing-box 1.11.15, a fresh download hashed locally)
// and re-verified 2026-09-27 (fresh download == pin == API digest).
// exe_sha256 and license_sha256 were computed from that verified archive;
// they let an installer check the extracted file itself, not only the zip.
//
// A platform with no entry has no pin, and a caller must refuse to install
// rather than fall back to an unverified download.
package singboxpin

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

//go:embed pin.json
var raw []byte

// Asset is one platform's release archive and the files vpn-pilot takes
// from it. All hashes are upper-case hex SHA-256.
type Asset struct {
	Archive       string `json:"archive"`
	ArchiveSHA256 string `json:"archive_sha256"`
	ArchiveSize   int64  `json:"archive_size"`
	ExeSHA256     string `json:"exe_sha256"`
	LicenseSHA256 string `json:"license_sha256"`
}

// Pin is the parsed pin.json.
type Pin struct {
	Version     string           `json:"version"`
	ReleaseBase string           `json:"release_base"`
	Assets      map[string]Asset `json:"assets"` // key: "<GOOS>-<GOARCH>"
}

var current = mustParse(raw)

// Current returns the pin compiled into this binary.
func Current() Pin { return current }

// Version is the pinned sing-box version, without the "v" prefix.
func Version() string { return current.Version }

// For returns the pinned asset for goos/goarch; ok=false means there is no
// pin for that platform and nothing may be installed for it.
func (p Pin) For(goos, goarch string) (Asset, bool) {
	a, ok := p.Assets[goos+"-"+goarch]
	return a, ok
}

// URL is the download location of a pinned asset.
func (p Pin) URL(a Asset) string {
	return fmt.Sprintf("%s/v%s/%s", strings.TrimRight(p.ReleaseBase, "/"), p.Version, a.Archive)
}

var sha256Hex = regexp.MustCompile(`^[0-9A-F]{64}$`)

// Parse decodes and validates a pin document. Exported for the test that
// holds the embedded file to the same rules the packager relies on.
func Parse(data []byte) (Pin, error) {
	var p Pin
	if err := json.Unmarshal(data, &p); err != nil {
		return Pin{}, fmt.Errorf("decode sing-box pin: %w", err)
	}
	if strings.TrimSpace(p.Version) == "" || strings.HasPrefix(p.Version, "v") {
		return Pin{}, fmt.Errorf("sing-box pin: version %q must be set and carry no \"v\" prefix", p.Version)
	}
	if !strings.HasPrefix(p.ReleaseBase, "https://") {
		return Pin{}, fmt.Errorf("sing-box pin: release_base %q must be https", p.ReleaseBase)
	}
	if len(p.Assets) == 0 {
		return Pin{}, fmt.Errorf("sing-box pin: no assets")
	}
	for key, a := range p.Assets {
		if !strings.Contains(a.Archive, p.Version) {
			return Pin{}, fmt.Errorf("sing-box pin %s: archive %q does not name version %s", key, a.Archive, p.Version)
		}
		for name, h := range map[string]string{"archive_sha256": a.ArchiveSHA256, "exe_sha256": a.ExeSHA256, "license_sha256": a.LicenseSHA256} {
			if !sha256Hex.MatchString(h) {
				return Pin{}, fmt.Errorf("sing-box pin %s: %s must be 64 upper-case hex digits", key, name)
			}
		}
		if a.ArchiveSize <= 0 {
			return Pin{}, fmt.Errorf("sing-box pin %s: archive_size must be positive", key)
		}
	}
	return p, nil
}

func mustParse(data []byte) Pin {
	p, err := Parse(data)
	if err != nil {
		panic(err)
	}
	return p
}
