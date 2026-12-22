package config

import (
	"strings"
	"testing"
)

// singbox.tun_stack is a closed enum: a misspelled stack silently falling back
// to "system" would defeat the knob's whole purpose (one-restart B133
// diagnosis).
func TestTUNStack_ValidatesEnum(t *testing.T) {
	err := loadYAML(t, `
version: 1
singbox:
  config_mode: auto
  tun_interface: pilot-tun
  tun_stack: gvizor
`)
	if err == nil || !strings.Contains(err.Error(), "singbox.tun_stack") {
		t.Fatalf("invalid tun_stack must fail naming the knob, got: %v", err)
	}

	for _, stack := range []string{"", "system", "gvisor", "mixed"} {
		body := "version: 1\nsingbox:\n  config_mode: auto\n  tun_interface: pilot-tun\n"
		if stack != "" {
			body += "  tun_stack: " + stack + "\n"
		}
		if err := loadYAML(t, body); err != nil {
			t.Fatalf("tun_stack %q rejected: %v", stack, err)
		}
	}
}
