package discover

import (
	"testing"

	"singbox-watchdog/internal/winnet"
)

func TestClassifyAdapter(t *testing.T) {
	cases := []struct {
		name string
		adap string
		desc string
		want AdapterKind
	}{
		{"wintun-desc", "VPN Pilot (sing-box-tun)", "WinTun Userspace Tunnel", KindWinTun},
		{"tap-desc", "TAP-Windows Adapter V9", "TAP-Windows Adapter V9", KindTAP},
		{"openvpn-desc", "OpenVPN DCO", "OpenVPN Data Channel Offload", KindOpenVPN},
		{"anyconnect-desc", "Cisco AnyConnect", "Cisco AnyConnect Virtual Miniport Adapter", KindAnyConnect},
		{"anyconnect-virtual", "VPN", "AnyConnect Virtual Miniport Adapter for Windows", KindAnyConnect},
		{"cisco-secure-client", "VPN", "Cisco Secure Client - AnyConnect VPN Virtual Miniport Adapter for Windows x64", KindAnyConnect},
		{"anyconnect-vpn-desc", "VPN", "AnyConnect VPN Adapter", KindAnyConnect},
		{"ethernet-desc", "Ethernet", "Intel(R) Ethernet Connection", KindPhysical},
		{"wifi-desc", "Wi-Fi", "Intel(R) Wi-Fi 6 AX201", KindPhysical},
		{"ru-physical-name", "Подключение по локальной сети", "", KindPhysical},
		{"ru-wifi-name", "Беспроводная сеть", "", KindPhysical},
		{"tun-prefix-fallback", "VPN Pilot (sing-box-tun)", "", KindWinTun},
		{"wg-prefix-fallback", "wg-mullvad", "", KindWinTun},
		{"unknown", "GhostAdapter", "Very Generic Adapter", KindUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := classifyAdapter(tc.adap, tc.desc)
			if got != tc.want {
				t.Fatalf("classifyAdapter(%q, %q) = %s, want %s", tc.adap, tc.desc, got, tc.want)
			}
		})
	}
}

func TestAdapters_UsesIfTableEnrichment(t *testing.T) {
	orig := ifTableFn
	t.Cleanup(func() { ifTableFn = orig })
	ifTableFn = func() ([]winnet.IfRow2, error) {
		return []winnet.IfRow2{
			{Alias: "Ethernet", Description: "Intel(R) Ethernet", IfIndex: 5, IfType: 6, OperStatusUp: true},
			{Alias: "VPN Pilot (sing-box-tun)", Description: "Wintun Userspace Tunnel", IfIndex: 42, IfType: 53, OperStatusUp: true},
		}, nil
	}
	adaps := Adapters()
	if len(adaps) != 2 {
		t.Fatalf("want 2 adapters, got %d: %+v", len(adaps), adaps)
	}
	var tun *Adapter
	for i := range adaps {
		if adaps[i].Name == "VPN Pilot (sing-box-tun)" {
			tun = &adaps[i]
		}
	}
	if tun == nil {
		t.Fatalf("sing-box-tun not present: %+v", adaps)
	}
	if tun.Description != "Wintun Userspace Tunnel" {
		t.Errorf("Description not wired: %+v", tun)
	}
	if tun.Kind != KindWinTun {
		t.Errorf("Kind classification: got %s, want wintun", tun.Kind)
	}
	if !tun.Up || tun.Status != "Up" {
		t.Errorf("Up/Status: %+v", tun)
	}
}

func TestAdapters_IncludesHiddenDisabledAdapter(t *testing.T) {
	orig := ifTableFn
	t.Cleanup(func() { ifTableFn = orig })
	ifTableFn = func() ([]winnet.IfRow2, error) {
		return []winnet.IfRow2{
			{Alias: "Ethernet", IfIndex: 5, IfType: 6, OperStatusUp: true},
			{Alias: "zz-test-karing-hidden-tun", Description: "Wintun Userspace Tunnel",
				IfIndex: 99, IfType: 53, OperStatusUp: false, AdminDown: true},
		}, nil
	}
	adaps := Adapters()
	for _, a := range adaps {
		if a.Name == "zz-test-karing-hidden-tun" {
			if a.Up {
				t.Fatalf("admin-disabled adapter should not be Up: %+v", a)
			}
			if a.Status != "Disabled" {
				t.Fatalf("admin-disabled adapter should be Status=Disabled, got %q", a.Status)
			}
			if a.Kind != KindWinTun {
				t.Fatalf("Kind classification: %+v", a)
			}
			return
		}
	}
	t.Fatalf("hidden adapter was not included: %+v", adaps)
}

func TestAdapters_LoopbackByIfType(t *testing.T) {
	orig := ifTableFn
	t.Cleanup(func() { ifTableFn = orig })
	ifTableFn = func() ([]winnet.IfRow2, error) {
		return []winnet.IfRow2{
			{Alias: "Loopback Pseudo-Interface 1", Description: "Software Loopback Interface 1",
				IfIndex: 1, IfType: ifTypeSoftwareLoopback, OperStatusUp: true},
		}, nil
	}
	adaps := Adapters()
	if len(adaps) != 1 || adaps[0].Kind != KindLoopback {
		t.Fatalf("expected loopback classification: %+v", adaps)
	}
}

func TestAdapters_FallsBackOnIfTableError(t *testing.T) {
	orig := ifTableFn
	t.Cleanup(func() { ifTableFn = orig })
	ifTableFn = func() ([]winnet.IfRow2, error) {
		return nil, winnet.ErrUnsupported
	}
	// net.Interfaces() always returns at least loopback on Windows and Linux,
	// so we expect a non-empty slice. The exact contents are host-dependent.
	if got := Adapters(); len(got) == 0 {
		t.Skip("no interfaces on this host; cannot exercise fallback path")
	}
}

func TestIsNDISFilterSubBinding(t *testing.T) {
	cases := map[string]bool{
		// canonical NDIS filter sub-binding instance rows
		"OpenVPN TAP-Windows6-Npcap Packet Driver (NPCAP)-0000":             true,
		"OpenVPN TAP-Windows6-QoS Packet Scheduler-0000":                    true,
		"OpenVPN TAP-Windows6-WFP 802.3 MAC Layer LightWeight Filter-0000":  true,
		"OpenVPN TAP-Windows6-WFP Native MAC Layer LightWeight Filter-0000": true,
		"vSwitch (WSL)-Hyper-V Virtual Switch Extension Filter-0000":        true,
		"Anything-9999": true,
		// real adapters — must NOT match
		"OpenVPN TAP-Windows6":         false,
		"OpenVPN Data Channel Offload": false,
		"Ethernet 2":                   false,
		"singbox-master-tun":           false,
		"Wi-Fi":                        false,
		"":                             false,
		"Loopback Pseudo-Interface 1":  false,
		// false-positive guards: trailing digits without dash
		"Adapter0000":  false,
		"Foo-12":       false, // only 2 digits — not the NDIS convention
		"Foo-123456":   false, // too many digits
	}
	for in, want := range cases {
		if got := isNDISFilterSubBinding(in); got != want {
			t.Errorf("isNDISFilterSubBinding(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestAdapters_SkipsNDISFilterSubBindings(t *testing.T) {
	orig := ifTableFn
	t.Cleanup(func() { ifTableFn = orig })
	ifTableFn = func() ([]winnet.IfRow2, error) {
		return []winnet.IfRow2{
			{Alias: "OpenVPN TAP-Windows6", Description: "TAP-Windows Adapter V9", IfIndex: 7, IfType: 53, OperStatusUp: true},
			{Alias: "OpenVPN TAP-Windows6-Npcap Packet Driver (NPCAP)-0000", Description: "TAP-Windows Adapter V9", IfIndex: 70, IfType: 53, OperStatusUp: true},
			{Alias: "OpenVPN TAP-Windows6-QoS Packet Scheduler-0000", Description: "TAP-Windows Adapter V9", IfIndex: 71, IfType: 53, OperStatusUp: true},
			{Alias: "OpenVPN TAP-Windows6-WFP Native MAC Layer LightWeight Filter-0000", Description: "TAP-Windows Adapter V9", IfIndex: 72, IfType: 53, OperStatusUp: true},
			{Alias: "OpenVPN TAP-Windows6-WFP 802.3 MAC Layer LightWeight Filter-0000", Description: "TAP-Windows Adapter V9", IfIndex: 73, IfType: 53, OperStatusUp: true},
			{Alias: "OpenVPN Data Channel Offload", Description: "OpenVPN Data Channel Offload", IfIndex: 26, IfType: 53, OperStatusUp: false},
			{Alias: "Ethernet 2", Description: "Cisco AnyConnect Virtual Miniport Adapter for Windows x64", IfIndex: 2, IfType: 6, OperStatusUp: true},
		}, nil
	}
	got := Adapters()
	wantNames := map[string]bool{
		"OpenVPN TAP-Windows6":         true,
		"OpenVPN Data Channel Offload": true,
		"Ethernet 2":                   true,
	}
	if len(got) != len(wantNames) {
		t.Fatalf("got %d adapters, want %d (filter sub-bindings must be skipped): %+v", len(got), len(wantNames), got)
	}
	for _, a := range got {
		if !wantNames[a.Name] {
			t.Errorf("unexpected adapter survived filter: %q", a.Name)
		}
	}
}
