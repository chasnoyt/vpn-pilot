//go:build windows

package winnet

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

// netClassKey is the network adapter device class under Control\Network.
const netClassKey = `SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}`

// NetConnectionNameExists reports whether any network connection registered
// under the adapter class carries this name in its Connection\Name value —
// the same key the orphaned-Wintun cleanup matches on. It sees adapters whose
// live NetAdapter binding is gone (an orphaned PnP device), which iphlpapi
// tables do not list.
func NetConnectionNameExists(name string) (bool, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return false, nil
	}
	root, err := registry.OpenKey(registry.LOCAL_MACHINE, netClassKey, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false, err
	}
	defer root.Close()
	subs, err := root.ReadSubKeyNames(-1)
	if err != nil {
		return false, err
	}
	for _, sub := range subs {
		k, err := registry.OpenKey(root, sub+`\Connection`, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		v, _, err := k.GetStringValue("Name")
		k.Close()
		if err == nil && strings.EqualFold(strings.TrimSpace(v), name) {
			return true, nil
		}
	}
	return false, nil
}
