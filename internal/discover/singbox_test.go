package discover

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseSingBoxJSON_MinimalTUN(t *testing.T) {
	raw := []byte(`{
		"inbounds":[{"type":"tun","interface_name":"VPN Pilot (sing-box-tun)","mtu":9000}],
		"outbounds":[{"type":"direct","tag":"direct","bind_interface":"Ethernet"}]
	}`)
	info, err := parseSingBoxJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if info.TUNInterfaceName != "VPN Pilot (sing-box-tun)" {
		t.Fatalf("want VPN Pilot (sing-box-tun), got %q", info.TUNInterfaceName)
	}
	if len(info.BindInterfaces) != 1 || info.BindInterfaces[0] != "Ethernet" {
		t.Fatalf("bind_interfaces wrong: %+v", info.BindInterfaces)
	}
}

func TestParseSingBoxJSON_DedupBindInterface(t *testing.T) {
	raw := []byte(`{
		"outbounds":[
			{"type":"direct","bind_interface":"VPN Pilot (sing-box-tun)"},
			{"type":"direct","bind_interface":"VPN Pilot (sing-box-tun)"},
			{"type":"direct","bind_interface":"Ethernet"},
			{"type":"direct"}
		]
	}`)
	info, err := parseSingBoxJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(info.BindInterfaces) != 2 {
		t.Fatalf("expected 2 unique, got %+v", info.BindInterfaces)
	}
}

func TestParseSingBoxJSON_NoTUN(t *testing.T) {
	raw := []byte(`{"inbounds":[{"type":"mixed","listen_port":2080}],"outbounds":[]}`)
	info, err := parseSingBoxJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	if info.TUNInterfaceName != "" || len(info.BindInterfaces) != 0 {
		t.Fatalf("want empty, got %+v", info)
	}
}

func TestParseSingBoxJSON_TolerantComments(t *testing.T) {
	raw := []byte(`{
		// comment
		"inbounds":[{"type":"tun","interface_name":"VPN Pilot (sing-box-tun)"}], /* block
		comment */
		"outbounds":[]
	}`)
	info, err := parseSingBoxJSON(raw)
	if err != nil {
		t.Fatalf("JSONC should parse: %v", err)
	}
	if info.TUNInterfaceName != "VPN Pilot (sing-box-tun)" {
		t.Fatalf("want VPN Pilot (sing-box-tun), got %q", info.TUNInterfaceName)
	}
}

func TestParseSingBoxJSON_Malformed(t *testing.T) {
	_, err := parseSingBoxJSON([]byte(`{ this is not json`))
	if err == nil {
		t.Fatal("expected parse error")
	}
}

func TestHasBindInterface(t *testing.T) {
	info := SingBoxInfo{BindInterfaces: []string{"VPN Pilot (sing-box-tun)", "Ethernet"}}
	if !info.HasBindInterface("VPN Pilot (sing-box-tun)") {
		t.Fatal("case-insensitive match failed")
	}
	if info.HasBindInterface("Wi-Fi") {
		t.Fatal("false positive")
	}
}

func TestParseSingBoxConfig_FileRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(`{"inbounds":[{"type":"tun","interface_name":"wg-mullvad"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := ParseSingBoxConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.TUNInterfaceName != "wg-mullvad" {
		t.Fatalf("want wg-mullvad, got %q", info.TUNInterfaceName)
	}
}

func TestParseSingBoxConfig_EmptyPath(t *testing.T) {
	if _, err := ParseSingBoxConfig(""); err == nil {
		t.Fatal("expected error on empty path")
	}
}

func TestParseSingBoxConfig_MissingFile(t *testing.T) {
	if _, err := ParseSingBoxConfig(filepath.Join(t.TempDir(), "nope.json")); err == nil {
		t.Fatal("expected error on missing file")
	}
}
