package vpnpolicy

import (
	"testing"

	"singbox-watchdog/internal/vpnconfig"
)

func TestBuildAccessGroupProposalFromVPNConfigHints(t *testing.T) {
	proposal, ok := BuildAccessGroupProposal("corporate", "openvpn", []vpnconfig.Profile{{
		Type:    "openvpn",
		Path:    "corp.ovpn",
		Routes:  []string{"10.20.0.0/16"},
		DNS:     []string{"10.1.1.1"},
		Domains: []string{"corp.example.com"},
	}})
	if !ok {
		t.Fatal("expected proposal")
	}
	if proposal.Name != "corporate" {
		t.Fatalf("Name = %q", proposal.Name)
	}
	if proposal.Group.Via != "openvpn" {
		t.Fatalf("Via = %q", proposal.Group.Via)
	}
	if len(proposal.Group.Domains) != 1 || proposal.Group.Domains[0] != "corp.example.com" {
		t.Fatalf("Domains = %#v", proposal.Group.Domains)
	}
	if len(proposal.Group.IPCidrs) != 1 || proposal.Group.IPCidrs[0] != "10.20.0.0/16" {
		t.Fatalf("IPCidrs = %#v", proposal.Group.IPCidrs)
	}
	if len(proposal.Group.DNS.Servers) != 1 || proposal.Group.DNS.Servers[0] != "10.1.1.1" {
		t.Fatalf("DNS servers = %#v", proposal.Group.DNS.Servers)
	}
}

func TestBuildAccessGroupProposalRejectsEmptyHints(t *testing.T) {
	if _, ok := BuildAccessGroupProposal("corporate", "openvpn", []vpnconfig.Profile{{Type: "openvpn"}}); ok {
		t.Fatal("empty hints should not produce proposal")
	}
}
