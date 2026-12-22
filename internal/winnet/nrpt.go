package winnet

// NRPTRule mirrors the slim subset of `Get-DnsClientNrptRule` output the
// watchdog reads. Namespace and NameServers are the registry-stored lists
// (REG_MULTI_SZ for Namespace, REG_SZ semicolon-separated for NameServers)
// already split into Go slices.
type NRPTRule struct {
	// Key is the rule's registry subkey name ("{GUID}") — the Name that
	// Get-DnsClientNrptRule reports and Set-DnsClientNrptRule -Name takes.
	Key         string
	DisplayName string
	Namespace   []string
	NameServers []string
}
