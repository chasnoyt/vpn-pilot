package leakwatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
)

func portsCfg() *config.Config {
	cfg := &config.Config{Clients: map[string]config.ClientSpec{
		"karing": {Type: config.TypeProxy, Port: 3066, SiblingPorts: []int{3065, 3167}},
		"cisco":  {Type: config.TypeTunnel, Adapter: "Ethernet 2"},
	}}
	cfg.SingBox.Overrides.ExtraInbounds = []map[string]any{
		{"type": "http", "listen_port": 18083, "tag": "http-bridge"},
		{"type": "mixed", "listen_port": 3067, "tag": "legacy-proxy-in"},
	}
	cfg.EgressBridge.Enabled = true
	cfg.EgressBridge.Listen = "127.0.0.1:18080"
	cfg.EgressBridge.Standby.Listen = "127.0.0.1:18082"
	return cfg
}

func TestBuildPortsFile_SplitsPilotFromUnderlay(t *testing.T) {
	pf := BuildPortsFile(portsCfg(), time.Unix(1_700_000_000, 0))

	if pf.Version != PortsFileVersion {
		t.Fatalf("version = %d, want %d", pf.Version, PortsFileVersion)
	}

	pilot := map[int]string{}
	for _, e := range pf.Pilot {
		pilot[e.Port] = e.Role
	}
	for port, role := range map[int]string{3067: RoleInbound, 18083: RoleInbound, 18080: RoleBridge, 18082: RoleStandby} {
		if pilot[port] != role {
			t.Errorf("pilot port %d role = %q, want %q", port, pilot[port], role)
		}
	}

	under := map[int]string{}
	for _, e := range pf.Underlay {
		under[e.Port] = e.Role
	}
	if under[3066] != RoleUpstream {
		t.Errorf("3066 role = %q, want %q (the port the pilot dials)", under[3066], RoleUpstream)
	}
	if under[3065] != RoleSibling || under[3167] != RoleSibling {
		t.Errorf("sibling roles = %v, want both %q", under, RoleSibling)
	}

	// The whole point of the file: a reader picking a path that must survive the
	// pilot being down must never land on a pilot port.
	for _, e := range pf.Underlay {
		if _, clash := pilot[e.Port]; clash {
			t.Errorf("port %d appears as both pilot and underlay", e.Port)
		}
	}
}

func TestBuildPortsFile_SkipsDisabledBridgeAndEmptyStandby(t *testing.T) {
	cfg := portsCfg()
	cfg.EgressBridge.Enabled = false
	if pf := BuildPortsFile(cfg, time.Now()); len(pf.Pilot) != 2 {
		t.Fatalf("pilot ports = %+v, want only the two inbounds when the bridge is off", pf.Pilot)
	}

	cfg = portsCfg()
	cfg.EgressBridge.Standby.Listen = ""
	pf := BuildPortsFile(cfg, time.Now())
	for _, e := range pf.Pilot {
		if e.Role == RoleStandby {
			t.Errorf("standby published with no listen address: %+v", e)
		}
	}
}

func TestWritePortsFile_AtomicAndReadable(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, PortsFileName)

	pf, err := WritePortsFile(path, portsCfg(), time.Unix(1_700_000_000, 0))
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	if len(pf.Pilot) == 0 {
		t.Fatalf("returned map = %+v, want the published contents back for logging", pf)
	}

	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	var got PortsFile
	if err := json.Unmarshal(blob, &got); err != nil {
		t.Fatalf("published file is not valid JSON: %v", err)
	}
	if len(got.Pilot) == 0 || len(got.Underlay) == 0 {
		t.Fatalf("round-tripped file = %+v, want both lists populated", got)
	}

	// Rewriting must leave exactly one file behind: a reader polling the
	// directory should never accumulate temp files.
	if _, err := WritePortsFile(path, portsCfg(), time.Now()); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 1 || ents[0].Name() != PortsFileName {
		names := make([]string, 0, len(ents))
		for _, e := range ents {
			names = append(names, e.Name())
		}
		t.Fatalf("directory = %v, want only %s", names, PortsFileName)
	}
}

func TestBuildPortsFile_NilConfigIsEmptyNotPanic(t *testing.T) {
	pf := BuildPortsFile(nil, time.Now())
	if len(pf.Pilot) != 0 || len(pf.Underlay) != 0 {
		t.Fatalf("pf = %+v, want empty", pf)
	}
}
