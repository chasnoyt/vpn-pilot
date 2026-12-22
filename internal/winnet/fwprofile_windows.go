//go:build windows

package winnet

import (
	"errors"
	"fmt"

	"golang.org/x/sys/windows/registry"
)

// Registry stores the firewall service reads. The local policy lives under
// SharedAccess\Parameters\FirewallPolicy, where the Private profile still
// carries its Windows XP name "StandardProfile"; Group Policy uses the modern
// names. Both hives are readable without elevation.
var firewallProfileKeys = map[NetworkCategory]struct{ local, policy string }{
	NetworkCategoryDomain: {
		local:  `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile`,
		policy: `SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile`,
	},
	NetworkCategoryPrivate: {
		local:  `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile`,
		policy: `SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile`,
	},
	NetworkCategoryPublic: {
		local:  `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile`,
		policy: `SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile`,
	},
}

// readFwValues reads one profile key. A missing key or value is not an error:
// a machine without Group Policy has no Policies\...\WindowsFirewall key at
// all, and the local store omits values still at their defaults.
func readFwValues(path string) (fwRegValues, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return fwRegValues{}, nil
		}
		return fwRegValues{}, fmt.Errorf("open firewall profile key %s: %w", path, err)
	}
	defer k.Close()
	var out fwRegValues
	if v, _, err := k.GetIntegerValue("EnableFirewall"); err == nil {
		out.enable = &v
	}
	if v, _, err := k.GetIntegerValue("DoNotAllowExceptions"); err == nil {
		out.blockAll = &v
	}
	return out, nil
}

// FirewallProfiles resolves the inbound policy of every Windows Firewall
// profile from the registry. Profiles whose local key cannot be read are
// omitted and the first such error is returned alongside whatever was read,
// so a caller can still act on the profiles it did get.
func FirewallProfiles() (map[NetworkCategory]FirewallProfile, error) {
	out := make(map[NetworkCategory]FirewallProfile, len(firewallProfileKeys))
	var firstErr error
	for cat, keys := range firewallProfileKeys {
		local, err := readFwValues(keys.local)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		policy, err := readFwValues(keys.policy)
		if err != nil {
			// Policy hive unreadable: fall back to the local store rather than
			// dropping the profile; the local value is still the best fact.
			policy = fwRegValues{}
		}
		out[cat] = resolveFirewallProfile(local, policy)
	}
	return out, firstErr
}
