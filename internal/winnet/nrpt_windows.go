//go:build windows

package winnet

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

const nrptRegistryPath = `System\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`

// NRPTRules enumerates Name Resolution Policy Table rules by reading the
// registry directly. Mirror of `Get-DnsClientNrptRule` semantics. Both
// per-machine static rules and GP-pushed rules live under the same hive.
//
// Per-call cost ~100 µs; never opens an SCM session and never spawns
// PowerShell. Best-effort: a missing root key (no NRPT configured) returns
// nil with no error.
func NRPTRules() ([]NRPTRule, error) {
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptRegistryPath, registry.READ)
	if err != nil {
		if err == registry.ErrNotExist {
			return nil, nil
		}
		return nil, err
	}
	defer root.Close()

	subkeys, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}

	out := make([]NRPTRule, 0, len(subkeys))
	for _, name := range subkeys {
		rule, ok := readNRPTRule(root, name)
		if !ok {
			continue
		}
		out = append(out, rule)
	}
	return out, nil
}

func readNRPTRule(root registry.Key, subkey string) (NRPTRule, bool) {
	k, err := registry.OpenKey(root, subkey, registry.READ)
	if err != nil {
		return NRPTRule{}, false
	}
	defer k.Close()

	rule := NRPTRule{Key: subkey}
	if v, _, err := k.GetStringValue("DisplayName"); err == nil {
		rule.DisplayName = v
	}
	if rule.DisplayName == "" {
		rule.DisplayName = subkey
	}

	// Namespace is REG_MULTI_SZ on modern Windows, REG_SZ on older builds.
	if vs, _, err := k.GetStringsValue("Name"); err == nil {
		rule.Namespace = sanitizeStrings(vs)
	} else if v, _, err := k.GetStringValue("Name"); err == nil {
		rule.Namespace = splitSemiList(v)
	}

	if v, _, err := k.GetStringValue("GenericDNSServers"); err == nil && v != "" {
		rule.NameServers = splitSemiList(v)
	}

	if rule.Namespace == nil && rule.NameServers == nil && rule.DisplayName == subkey {
		return NRPTRule{}, false
	}
	return rule, true
}

func sanitizeStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func splitSemiList(raw string) []string {
	parts := strings.Split(raw, ";")
	out := make([]string, 0, len(parts))
	for _, s := range parts {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
