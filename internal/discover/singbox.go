package discover

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strings"
)

// SingBoxInfo is the slice of the sing-box config.json that the watchdog
// cares about: the TUN inbound (so we can pre-fill singbox.tun_adapters) and
// the outbound bind_interface list (for bind_interface coverage checks).
// Fields are empty when the config doesn't declare them; that's not an
// error, just a signal to callers to skip the related check.
type SingBoxInfo struct {
	TUNInterfaceName string   // from inbounds[type=tun].interface_name
	BindInterfaces   []string // unique, non-empty outbound.bind_interface values
}

// ParseSingBoxConfig reads path and extracts the interesting fields.
// Tolerates // and /* */ comments (some users keep JSONC-shaped files
// despite sing-box not loading them directly; we only use this for
// diagnostic purposes so we accept them here).
//
// Returns a populated SingBoxInfo plus an error when the file couldn't be
// read or parsed. Empty info + nil error is valid: the config parsed but
// declares no TUN / no bind_interface.
func ParseSingBoxConfig(path string) (SingBoxInfo, error) {
	if path == "" {
		return SingBoxInfo{}, errors.New("empty path")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return SingBoxInfo{}, fmt.Errorf("read: %w", err)
	}
	return parseSingBoxJSON(data)
}

func parseSingBoxJSON(data []byte) (SingBoxInfo, error) {
	cleaned := stripJSONComments(data)
	var parsed struct {
		Inbounds []struct {
			Type          string `json:"type"`
			InterfaceName string `json:"interface_name"`
		} `json:"inbounds"`
		Outbounds []struct {
			Type          string `json:"type"`
			Tag           string `json:"tag"`
			BindInterface string `json:"bind_interface"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(cleaned, &parsed); err != nil {
		return SingBoxInfo{}, fmt.Errorf("parse: %w", err)
	}
	info := SingBoxInfo{}
	for _, in := range parsed.Inbounds {
		if in.Type == "tun" && in.InterfaceName != "" {
			info.TUNInterfaceName = in.InterfaceName
			break
		}
	}
	seen := make(map[string]bool)
	for _, ob := range parsed.Outbounds {
		if ob.BindInterface == "" {
			continue
		}
		key := strings.ToLower(ob.BindInterface)
		if seen[key] {
			continue
		}
		seen[key] = true
		info.BindInterfaces = append(info.BindInterfaces, ob.BindInterface)
	}
	return info, nil
}

// stripJSONComments removes // line comments and /* ... */ block comments
// from raw JSON so the tolerant parser can read JSONC-shaped sing-box
// configs. Intentionally simple: it does NOT handle // inside strings (if a
// user has "//" in a legitimate string value the cleaner will corrupt it —
// acceptable for diagnostic-only parsing).
var (
	reLineComment  = regexp.MustCompile(`(?m)//[^\n]*$`)
	reBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
)

func stripJSONComments(data []byte) []byte {
	out := reBlockComment.ReplaceAll(data, nil)
	out = reLineComment.ReplaceAll(out, nil)
	return out
}

// HasBindInterface reports whether iface is present (case-insensitive) in
// info.BindInterfaces. Helper used by the doctor's bind_interface coverage
// check so callers don't re-implement the lowercase compare.
func (info SingBoxInfo) HasBindInterface(iface string) bool {
	target := strings.ToLower(iface)
	for _, b := range info.BindInterfaces {
		if strings.ToLower(b) == target {
			return true
		}
	}
	return false
}
