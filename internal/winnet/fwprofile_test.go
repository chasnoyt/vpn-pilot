package winnet

import "testing"

func u64(v uint64) *uint64 { return &v }

// The registry stores omit values still at their defaults; the service default
// is "firewall on, allowed apps allowed".
func TestResolveFirewallProfile_DefaultsWhenAbsent(t *testing.T) {
	got := resolveFirewallProfile(fwRegValues{}, fwRegValues{})
	if !got.Enabled || got.BlockAllInbound || got.FromPolicy {
		t.Fatalf("absent values must resolve to enabled/no-shield/local, got %+v", got)
	}
}

// Live specimen (2026-09-02): PublicProfile\DoNotAllowExceptions=1 in the local
// store, no Group Policy key — the B133 root cause on this machine.
func TestResolveFirewallProfile_LocalShield(t *testing.T) {
	got := resolveFirewallProfile(fwRegValues{enable: u64(1), blockAll: u64(1)}, fwRegValues{})
	if !got.Enabled || !got.BlockAllInbound || got.FromPolicy {
		t.Fatalf("local DoNotAllowExceptions=1 must read as a local shield, got %+v", got)
	}
}

// A policy value wins over the local one, in both directions, and is marked
// as coming from policy so the CTA can say "Group Policy" instead of sending
// the user to a Windows Security switch that is greyed out.
func TestResolveFirewallProfile_PolicyOverridesLocal(t *testing.T) {
	got := resolveFirewallProfile(fwRegValues{blockAll: u64(0)}, fwRegValues{blockAll: u64(1)})
	if !got.BlockAllInbound || !got.FromPolicy {
		t.Fatalf("policy shield must override a local non-shield, got %+v", got)
	}
	got = resolveFirewallProfile(fwRegValues{blockAll: u64(1)}, fwRegValues{blockAll: u64(0)})
	if got.BlockAllInbound || !got.FromPolicy {
		t.Fatalf("policy non-shield must override a local shield, got %+v", got)
	}
}

func TestResolveFirewallProfile_DisabledFirewall(t *testing.T) {
	got := resolveFirewallProfile(fwRegValues{enable: u64(0), blockAll: u64(1)}, fwRegValues{})
	if got.Enabled {
		t.Fatalf("EnableFirewall=0 must read as disabled, got %+v", got)
	}
	// The shield flag is still reported as stored; callers gate on Enabled.
	if !got.BlockAllInbound {
		t.Fatalf("stored shield flag must survive a disabled firewall, got %+v", got)
	}
}
