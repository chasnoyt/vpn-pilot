package clientmeta

import (
	"testing"

	"singbox-watchdog/internal/config"
)

func TestKnownTUNAdapterNeedles(t *testing.T) {
	cases := []struct {
		kind string
		want []string
	}{
		{config.KindKaring, []string{"karing"}},
		{config.KindV2rayN, []string{"v2rayn", "v2ray", "xray"}},
		{config.KindHiddify, []string{"hiddify"}},
		{config.KindThrone, []string{"throne", "nekoray"}},
		{config.KindHapp, []string{"happ"}},
		// Tunnel-class clients don't expose a client-side TUN mode the same way.
		{config.KindCisco, nil},
		{config.KindOpenVPN, nil},
		{config.KindAmneziaWG, nil},
		{config.KindGeneric, nil},
		{"", nil},
		{"unknown-kind-value", nil},
	}
	for _, tc := range cases {
		got := KnownTUNAdapterNeedles(tc.kind)
		if !equalStrings(got, tc.want) {
			t.Errorf("KnownTUNAdapterNeedles(%q) = %v, want %v", tc.kind, got, tc.want)
		}
	}
}

func TestProcessIdentifiesOtherProxyKind(t *testing.T) {
	cases := []struct {
		process  string
		selfKind string
		want     bool
	}{
		// v2rayN listener on the shared 10808 default must not be read as Happ.
		{"v2rayN", config.KindHapp, true},
		{"v2rayN.exe", config.KindHapp, true},
		// Happ listener must not be read as v2rayN.
		{"Happ", config.KindV2rayN, true},
		// Own process never counts as "other".
		{"v2rayN", config.KindV2rayN, false},
		{"Happ", config.KindHapp, false},
		// Throne alias still identifies Throne, not Happ.
		{"nekoray", config.KindHapp, true},
		// Empty / unknown process is not attributable.
		{"", config.KindHapp, false},
		{"chrome", config.KindHapp, false},
	}
	for _, tc := range cases {
		if got := ProcessIdentifiesOtherProxyKind(tc.process, tc.selfKind); got != tc.want {
			t.Errorf("ProcessIdentifiesOtherProxyKind(%q, %q) = %v, want %v", tc.process, tc.selfKind, got, tc.want)
		}
	}
}

func TestProcessNamesForBypass_OpenVPNIncludesConnect(t *testing.T) {
	// kind:openvpn covers both community OpenVPN and OpenVPN Connect v3; the
	// bypass list must carry OpenVPN Connect's agent so sing-box TUN never
	// intercepts the tunnel it maintains.
	got := ProcessNamesForBypass(config.ClientSpec{Kind: config.KindOpenVPN})
	for _, want := range []string{"openvpn.exe", "OpenVPNConnect.exe", "ovpnagent.exe"} {
		found := false
		for _, g := range got {
			if g == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("ProcessNamesForBypass(openvpn) missing %q; got %v", want, got)
		}
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
