package sbgen

import (
	"testing"

	"singbox-watchdog/internal/config"
)

// singbox.tun_stack must reach the generated TUN inbound verbatim; empty keeps
// the pinned default so existing goldens (and running installs) do not shift.
func TestBuild_TUNStackKnob(t *testing.T) {
	for _, tc := range []struct {
		knob string
		want string
	}{
		{knob: "", want: defaultTUNStack},
		{knob: config.TUNStackGvisor, want: "gvisor"},
		{knob: config.TUNStackMixed, want: "mixed"},
	} {
		cfg := managedCfg(nil, "p", nil)
		cfg.SingBox.TUNStack = tc.knob
		cfg.Profiles = map[string][]string{}
		cfg.DefaultProfile = ""

		out, err := Build(cfg, "", nil)
		if err != nil {
			t.Fatalf("Build(tun_stack=%q): %v", tc.knob, err)
		}
		inbound := out["inbounds"].([]map[string]any)[0]
		if inbound["stack"] != tc.want {
			t.Fatalf("tun_stack=%q: stack = %v, want %q", tc.knob, inbound["stack"], tc.want)
		}
	}
}
