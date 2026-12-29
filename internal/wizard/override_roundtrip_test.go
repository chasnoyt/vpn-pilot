package wizard

import (
	"reflect"
	"testing"
)

func TestSave_StructuredPatchValues(t *testing.T) {
	before, after := saveAndReloadPolicy(t, `
singbox:
  path: sing-box.exe
  config_mode: auto
  overrides:
    patches:
      - op: replace
        path: /inbounds/0/route_address
        value: [192.0.2.0/24, 198.51.100.0/24]
      - op: add
        path: /route/rules/-
        value: {domain_suffix: [docs.example], outbound: direct}
      - op: replace
        path: /log/level
        value: warn
      - op: remove
        path: /inbounds/0/mtu
`)
	for i, p := range before.SingBox.Overrides.Patches {
		if !reflect.DeepEqual(after.SingBox.Overrides.Patches[i], p) {
			t.Errorf("save changed patch for %s", p.Path)
		}
	}
}

func TestSave_QuotedNames(t *testing.T) {
	before, after := saveAndReloadPolicy(t, `
singbox: {config_mode: auto, path: sing-box.exe}
clients:
  "proxy, work": {type: proxy, run_by: user, port: 1080}
profiles:
  "work #1": ["proxy, work"]
default_profile: "work #1"
access_groups:
  "office: external":
    via: "proxy, work"
    domains: [office.example]
`)
	if !reflect.DeepEqual(before.Profiles, after.Profiles) || before.DefaultProfile != after.DefaultProfile ||
		!reflect.DeepEqual(before.AccessGroups, after.AccessGroups) {
		t.Error("save changed names or references")
	}
}
