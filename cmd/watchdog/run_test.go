package main

import (
	"testing"
	"time"

	"singbox-watchdog/internal/config"
)

func TestBuildProfileClientRows_CarriesClientColor(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing": {
				RunBy: config.RunByMaster,
				Type:  config.TypeProxy,
				Kind:  config.KindKaring,
				Color: config.ClientColorBlue,
				Port:  7890,
				Path:  "C:/karing/karing.exe",
			},
		},
		Profiles: map[string][]string{"p": {"karing"}},
	}

	rows := buildProfileClientRows(cfg)
	if got := rows["p"][0].Color; got != config.ClientColorBlue {
		t.Fatalf("ClientRow.Color = %q, want %q", got, config.ClientColorBlue)
	}
}

func TestBuildProfileClientRows_CarriesOperationalFields(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"ov": {
				RunBy:           config.RunByMaster,
				Type:            config.TypeTunnel,
				Kind:            config.KindOpenVPN,
				Path:            "C:/OpenVPN/bin/openvpn.exe",
				Args:            []string{"--config", "corp.ovpn"},
				Adapter:         "OV-Corp",
				Stop:            config.StopKill,
				ShutdownTimeout: 5 * time.Second,
				Profile:         "corp.ovpn",
				AdapterWatcher:  true,
				WaitForUp:       30 * time.Second,
				Hint:            "connect corp",
			},
		},
		Profiles: map[string][]string{"p": {"ov"}},
	}

	row := buildProfileClientRows(cfg)["p"][0]
	if !row.AdapterWatcher || row.WaitForUp != 30*time.Second || row.Stop != config.StopKill {
		t.Fatalf("operational fields not projected: %+v", row)
	}
	if row.Path == "" || len(row.Args) != 2 || row.Profile != "corp.ovpn" {
		t.Fatalf("runner/profile fields not projected: %+v", row)
	}
}
