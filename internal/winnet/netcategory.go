package winnet

import (
	"fmt"
	"strings"
)

// NetworkCategory is the Network Location Awareness (NLA) category of the
// network a connected interface is attached to. Windows Firewall applies
// exactly one profile per interface, and this category selects it: Public ->
// PublicProfile, Private -> StandardProfile (shown as "Private"), Domain ->
// DomainProfile. A freshly created virtual adapter with no gateway — a TUN —
// lands in Public unless the user moved its network.
type NetworkCategory int

const (
	NetworkCategoryPublic  NetworkCategory = 0 // NLM_NETWORK_CATEGORY_PUBLIC
	NetworkCategoryPrivate NetworkCategory = 1 // NLM_NETWORK_CATEGORY_PRIVATE
	NetworkCategoryDomain  NetworkCategory = 2 // NLM_NETWORK_CATEGORY_DOMAIN_AUTHENTICATED
)

// String returns the name Windows uses for the category. Not by accident it is
// also the value Set-NetFirewallProfile -Profile and Set-NetConnectionProfile
// -NetworkCategory accept, so callers can splice it into a call to action
// verbatim.
func (c NetworkCategory) String() string {
	switch c {
	case NetworkCategoryPublic:
		return "Public"
	case NetworkCategoryPrivate:
		return "Private"
	case NetworkCategoryDomain:
		return "Domain"
	}
	return fmt.Sprintf("category(%d)", int(c))
}

// findIfRowByAlias picks the interface whose alias matches, case-insensitively
// and ignoring surrounding whitespace — the same matching discover uses for
// configured adapter names. Shared by the Windows implementation and tests.
func findIfRowByAlias(rows []IfRow2, alias string) (IfRow2, bool) {
	want := strings.ToLower(strings.TrimSpace(alias))
	if want == "" {
		return IfRow2{}, false
	}
	for _, r := range rows {
		if strings.ToLower(strings.TrimSpace(r.Alias)) == want {
			return r, true
		}
	}
	return IfRow2{}, false
}
