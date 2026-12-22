package winnet

import (
	"errors"
	"strings"
)

// ErrAdapterNotFound is returned when no interface carries the requested alias.
var ErrAdapterNotFound = errors.New("winnet: no adapter with this alias")

// AdapterState is the slice of `Get-NetAdapter -Name <alias> -IncludeHidden`
// the guards read (dnscleanup, tunnelhealth): Status, ifIndex and the
// InterfaceGuid that keys the adapter's TCP/IP registry settings. Answered
// from iphlpapi instead of a PowerShell spawn: on 2026-10-02 the startup ran
// ~28 PowerShell children, most of them these reads (B159).
//
// Status uses the cmdlet's words for the states the callers distinguish:
// "Up", "Disabled" (administratively down) and "Disconnected" (everything
// else that is not operationally up). Callers only branch on "Up".
type AdapterState struct {
	Status  string
	IfIndex int
	GUID    string
}

// AdapterStateByAlias finds the interface whose alias equals alias
// (case-insensitive, like Get-NetAdapter -Name).
func AdapterStateByAlias(alias string) (AdapterState, error) {
	rows, err := IfTable2()
	if err != nil {
		return AdapterState{}, err
	}
	return adapterStateFromRows(rows, alias)
}

func adapterStateFromRows(rows []IfRow2, alias string) (AdapterState, error) {
	alias = strings.TrimSpace(alias)
	for _, r := range rows {
		if alias == "" || !strings.EqualFold(r.Alias, alias) {
			continue
		}
		return AdapterState{Status: adapterStatusText(r), IfIndex: int(r.IfIndex), GUID: r.InterfaceGuid}, nil
	}
	return AdapterState{}, ErrAdapterNotFound
}

func adapterStatusText(r IfRow2) string {
	switch {
	case r.AdminDown:
		return "Disabled"
	case r.OperStatusUp:
		return "Up"
	}
	return "Disconnected"
}

// InterfaceDNSServersByIndex returns the DNS servers configured on the
// interface, IPv4 first then IPv6, in the order Windows uses them: the static
// NameServer list when set, else the DHCP-learned DhcpNameServer list. This is
// what Get-DnsClientServerAddress reports minus Windows' built-in IPv6
// site-local fallback (fec0:0:0:ffff::1-3), which is not configuration and
// which no reset can clear (verified 2026-10-02: identical on every adapter
// with real DNS, the fallback was the only difference).
func InterfaceDNSServersByIndex(ifIndex int) ([]string, error) {
	rows, err := IfTable2()
	if err != nil {
		return nil, err
	}
	for _, r := range rows {
		if int(r.IfIndex) == ifIndex {
			return InterfaceDNSServers(r.InterfaceGuid)
		}
	}
	return nil, ErrAdapterNotFound
}

// splitNameServerList splits a registry NameServer / DhcpNameServer value:
// comma-separated when set statically, space-separated when DHCP-learned.
func splitNameServerList(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == ';' }) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
