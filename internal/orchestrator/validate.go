package orchestrator

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"singbox-watchdog/internal/config"
)

// validateSingBoxConfig reads a sing-box JSON file at jsonPath and returns
// human-readable warnings when its outbound.bind_interface references don't
// match the adapters declared for tunnel clients in the active profile.
//
// In auto config mode this runs against the freshly-generated effective.json
// (after sbgen.Write succeeded) — drift is impossible by construction so the
// check is residual/structural reassurance. In manual config mode it runs against
// the user's hand-maintained JSON — load-bearing (catches drift between
// config.yaml and the user's JSON).
//
// Best-effort: any parse error aborts validation silently (the sing-box
// config format is not under our control; users commonly have comments that
// break encoding/json, and we don't want to block startup on that). No
// warnings is indistinguishable from "could not parse" — both return nil.
func validateSingBoxConfig(cfg *config.Config, jsonPath, profile string) []string {
	if jsonPath == "" || profile == "" {
		return nil
	}
	data, err := os.ReadFile(jsonPath)
	if err != nil {
		return nil
	}
	var parsed struct {
		Outbounds []struct {
			Type          string `json:"type"`
			Tag           string `json:"tag"`
			BindInterface string `json:"bind_interface"`
		} `json:"outbounds"`
	}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return nil
	}

	// Collect adapters declared by tunnel clients in the active profile.
	wanted := make(map[string]string) // adapter -> client name
	for _, client := range cfg.Profiles[profile] {
		spec, ok := cfg.Clients[client]
		if !ok {
			continue
		}
		if spec.Type != config.TypeTunnel || spec.Adapter == "" {
			continue
		}
		wanted[strings.ToLower(spec.Adapter)] = client
	}

	seen := make(map[string]bool)
	for _, ob := range parsed.Outbounds {
		if ob.BindInterface == "" {
			continue
		}
		seen[strings.ToLower(ob.BindInterface)] = true
	}

	var warnings []string
	for adapter, client := range wanted {
		if !seen[adapter] {
			warnings = append(warnings, fmt.Sprintf(
				"singbox config: no outbound binds to %q (declared by client %q)",
				adapter, client))
		}
	}
	return warnings
}
