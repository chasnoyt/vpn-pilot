package config

import (
	"strings"
	"testing"
)

func hostFallbackYAML(exe, mode, names string) string {
	return strings.Replace(nrptGateYAML(exe, "    - namespace: .corp.example\n      name_servers: [172.19.0.2]\n"),
		"config_mode: auto", "config_mode: "+mode, 1) + "host_fallback:\n  names: [" + names + "]\n"
}

func TestLoad_HostFallbackParses(t *testing.T) {
	cfg, _, err := Load(writeYAML(t, hostFallbackYAML(execPath(t), "auto", "wiki.corp.example, Git.corp.example")))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if n := cfg.HostFallback.Names; len(n) != 2 || n[0] != "wiki.corp.example" {
		t.Fatalf("names = %q", n)
	}
	clone := cfg.Clone()
	clone.HostFallback.Names[0] = "changed"
	if cfg.HostFallback.Names[0] == "changed" {
		t.Fatal("Clone shares the names")
	}
}

func TestLoad_HostFallbackRejectsWhatItCannotServe(t *testing.T) {
	exe := execPath(t)
	for _, name := range []string{`"*.corp.example"`, ".corp.example", "intranet", "192.0.2.10", `"wiki.corp.example:443"`, `"https://wiki.corp.example"`, `""`} {
		if _, _, err := Load(writeYAML(t, hostFallbackYAML(exe, "auto", name))); err == nil || !strings.Contains(err.Error(), "host_fallback.names[0]") {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	if err := (&Config{SingBox: SingBox{ConfigMode: SingBoxConfigModeManual}, HostFallback: HostFallback{Names: []string{"wiki.corp.example"}}}).validateHostFallback(); err == nil {
		t.Error("manual mode accepted")
	}
}
