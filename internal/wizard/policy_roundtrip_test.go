package wizard

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"singbox-watchdog/internal/config"
)

// Start with accepted YAML so the comparison includes defaults and migration.
func saveAndReloadPolicy(t *testing.T, body string) (*config.Config, *config.Config) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _, err := config.Load(path)
	if err != nil {
		t.Fatalf("input: %v", err)
	}
	if _, err := Save(before, path); err != nil {
		t.Fatal(err)
	}
	after, _, err := config.Load(path)
	if err != nil {
		t.Fatalf("saved policy: %v", err)
	}
	return before, after
}

func TestSave_RoutingPolicy(t *testing.T) {
	before, after := saveAndReloadPolicy(t, `
singbox:
  path: sing-box.exe
  config_mode: auto
  profile_switch: hot
  tun_stack: mixed
  tun_route_exclude_address: [192.0.2.0/24]
  admin_bypass_hosts: [198.51.100.9]
clients:
  primary:
    run_by: user
    type: proxy
    port: 1080
    sibling_ports: [1081, 1082]
    on_down: {outbound: via:backup, dns: spare}
  backup: {run_by: user, type: proxy, port: 2080}
profiles: {work: [primary, backup]}
default_profile: work
routing:
  auto_process_bypass: false
  on_client_down: block
  rules:
    - match: {ip_cidr: [203.0.113.0/24]}
      outbound: via:primary
      killswitch: true
    - match: {network: [tcp], port: [443], port_range: ["8000:8010"], rule_set: [apps]}
      outbound: via:backup
dns:
  servers:
    - {tag: spare, address: 192.0.2.53, via: backup}
`)
	for _, field := range []struct {
		name string
		want any
		got  any
	}{
		{"singbox", before.SingBox, after.SingBox},
		{"clients", before.Clients, after.Clients},
		{"auto_process_bypass", before.Routing.AutoProcessBypass, after.Routing.AutoProcessBypass},
		{"killswitch", before.Routing.Rules[0].Killswitch, after.Routing.Rules[0].Killswitch},
		{"match", before.Routing.Rules[1].Match, after.Routing.Rules[1].Match},
	} {
		if !reflect.DeepEqual(field.want, field.got) {
			t.Errorf("save changed %s", field.name)
		}
	}
}

func TestSave_HostPolicy(t *testing.T) {
	before, after := saveAndReloadPolicy(t, `
singbox: {config_mode: auto, path: sing-box.exe}
clash_api: {enabled: false}
dns: {force_system_resolver: true}
host_fallback: {names: [wiki.corp.example]}
nrpt:
  rules:
    - namespace: .corp.example
      name_servers: [192.0.2.53, 192.0.2.54]
leakwatch:
  redirect_system_proxy: false
  enforce: false
  desktop_notifications: false
  known_bypass: [{process: app.exe, note: "local app"}]
supervisor:
  adapter_watch_mode: poll
  tun_guard: {extra_adapters: [extra]}
`)
	if after.ClashAPI.IsEnabled() {
		t.Error("re-enabled clash_api")
	}
	if !after.DNS.ForceSystemResolver {
		t.Error("lost force_system_resolver")
	}
	if !reflect.DeepEqual(after.HostFallback, before.HostFallback) {
		t.Error("lost host_fallback")
	}
	if !reflect.DeepEqual(after.NRPT, before.NRPT) {
		t.Error("lost nrpt")
	}
	if !reflect.DeepEqual(after.LeakWatch, before.LeakWatch) {
		t.Error("lost leakwatch")
	}
	if !reflect.DeepEqual(after.Supervisor, before.Supervisor) {
		t.Error("changed supervisor settings")
	}
}
