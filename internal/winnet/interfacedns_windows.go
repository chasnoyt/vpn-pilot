//go:build windows

package winnet

import (
	"errors"
	"strings"

	"golang.org/x/sys/windows/registry"
)

// InterfaceDNSServers reads the configured DNS servers of the interface with
// the given InterfaceGuid ("{...}") from Tcpip and Tcpip6 Parameters\Interfaces.
// A missing key or value is "nothing configured", not an error.
func InterfaceDNSServers(guid string) ([]string, error) {
	guid = strings.TrimSpace(guid)
	if guid == "" {
		return nil, ErrAdapterNotFound
	}
	var out []string
	for _, svc := range []string{"Tcpip", "Tcpip6"} {
		path := `SYSTEM\CurrentControlSet\Services\` + svc + `\Parameters\Interfaces\` + guid
		k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
		if err != nil {
			if errors.Is(err, registry.ErrNotExist) {
				continue
			}
			return nil, err
		}
		v := readNameServerValue(k, "NameServer")
		if v == "" {
			v = readNameServerValue(k, "DhcpNameServer")
		}
		k.Close()
		out = append(out, splitNameServerList(v)...)
	}
	return out, nil
}

func readNameServerValue(k registry.Key, name string) string {
	if v, _, err := k.GetStringValue(name); err == nil {
		return v
	}
	if vs, _, err := k.GetStringsValue(name); err == nil {
		return strings.Join(vs, ",")
	}
	return ""
}
