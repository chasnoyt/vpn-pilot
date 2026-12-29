package config

import "testing"

func TestTUNCarriesIPv6(t *testing.T) {
	var none *Config
	if none.TUNCarriesIPv6() {
		t.Error("a nil config must report no IPv6")
	}
	patch := func(op, path string, value any) Overrides {
		return Overrides{Patches: []JSONPatchOp{{Op: op, Path: path, Value: value}}}
	}
	tun := func(fields map[string]any) Overrides {
		fields["type"] = "tun"
		return Overrides{ExtraInbounds: []map[string]any{fields}}
	}
	v6routes := []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}
	for name, tc := range map[string]struct {
		ov     Overrides
		routes []string
		want   bool
	}{
		"generated TUN":                {want: false},
		"extra tun, legacy field":      {ov: tun(map[string]any{"inet6_address": "fdfe:dcba:9876::1/126"}), want: true},
		"extra tun, address list":      {ov: tun(map[string]any{"address": []any{"192.0.2.1/30", "fdfe::1/126"}}), want: true},
		"extra tun, IPv4 only":         {ov: tun(map[string]any{"address": []any{"192.0.2.1/30"}}), want: false},
		"extra mixed inbound":          {ov: Overrides{ExtraInbounds: []map[string]any{{"type": "mixed", "address": "::1"}}}, want: false},
		"patched address with routes":  {ov: patch("add", "/inbounds/0/address/-", "fdfe::1/126"), routes: v6routes, want: true},
		"replaced address with routes": {ov: patch("replace", "/inbounds/0/address", []any{"172.19.0.1/30", "fdfe::1/126"}), routes: v6routes, want: true},
		"patched address, no v6 route": {ov: patch("add", "/inbounds/0/address/-", "fdfe::1/126"), want: false},
		"patched route only":           {ov: patch("add", "/inbounds/0/route_exclude_address/-", "fdfe::/16"), routes: v6routes, want: false},
		"routes without an address":    {routes: v6routes, want: false},
	} {
		c := &Config{SingBox: SingBox{Overrides: tc.ov, TUNRouteAddress: tc.routes}}
		if got := c.TUNCarriesIPv6(); got != tc.want {
			t.Errorf("%s: TUNCarriesIPv6 = %v, want %v", name, got, tc.want)
		}
	}
}
