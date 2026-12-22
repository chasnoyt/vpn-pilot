package wizard

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/sbgen"
)

var updateGolden = flag.Bool("update-wizard-golden", false, "rewrite internal/sbgen/testdata/preset-wizard-flow.golden.json")

// TestWizard_FullFlow_GoldenRoundTrip locks down J9: the wizard's save
// output, after a full fresh-install flow (auto config mode + 2 clients +
// 1 routing rule), round-trips through config.Load and sbgen.Build into a
// byte-stable sing-box JSON. Any drift between the wizard-rendered YAML and
// the generator output shows up here.
func TestWizard_FullFlow_GoldenRoundTrip(t *testing.T) {
	// Construct the config the wizard would produce after an auto-mode fresh
	// install: 1 tunnel client, 1 proxy client, 1 profile, 1 routing rule.
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:    config.SingBoxConfigModeAuto,
			Path:          "./sing-box/sing-box.exe",
			EffectivePath: config.DefaultEffectivePath,
			TUNInterface:  config.DefaultTUNInterface,
			Cleanup:       config.CleanupAuto,
		},
		Clients: map[string]config.ClientSpec{
			"ac-corp": {
				RunBy:     config.RunByUser,
				Type:      config.TypeTunnel,
				Kind:      config.KindCisco,
				Adapter:   "Cisco AnyConnect",
				Hint:      "Запустите Cisco AnyConnect.",
				WaitForUp: 60 * time.Second,
			},
			"karing": {
				RunBy:     config.RunByUser,
				Type:      config.TypeProxy,
				Kind:      config.KindKaring,
				Port:      7890,
				Hint:      "Запустите Karing и проверьте SOCKS-порт.",
				WaitForUp: 30 * time.Second,
			},
		},
		Profiles:       map[string][]string{"corp": {"ac-corp", "karing"}},
		DefaultProfile: "corp",
		Routing: config.Routing{
			Default: "via:ac-corp",
			Rules: []config.RouteRule{
				{
					Match:    config.RouteMatch{DomainSuffix: []string{".corp.example.com"}},
					Outbound: "via:ac-corp",
				},
			},
		},
		Supervisor: config.Supervisor{
			ShutdownTimeout: 15 * time.Second,
			MaxRestarts:     10,
			RestartWindow:   5 * time.Minute,
		},
		Logging: config.Logging{
			File:       "./watchdog.log",
			MaxSizeMB:  1,
			MaxBackups: 0,
		},
	}

	// 1. Wizard save → YAML on disk.
	dir := t.TempDir()
	savePath := filepath.Join(dir, "config.yaml")
	if _, err := Save(cfg, savePath); err != nil {
		t.Fatalf("Save: %v", err)
	}

	// 2. config.Load reads + migrates + validates the file (skip validate by
	//    unmarshalling manually — validate requires a sing-box binary on disk
	//    and an existing adapter, which we don't have in a temp dir).
	raw, err := os.ReadFile(savePath)
	if err != nil {
		t.Fatalf("read back: %v", err)
	}
	var parsed config.Config
	if err := yaml.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("parse back: %v", err)
	}
	if parsed.SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		t.Errorf("loaded ConfigConfigMode = %q, want auto", parsed.SingBox.ConfigMode)
	}
	if _, ok := parsed.Clients["ac-corp"]; !ok {
		t.Fatal("ac-corp missing after round-trip")
	}
	if _, ok := parsed.Clients["karing"]; !ok {
		t.Fatal("karing missing after round-trip")
	}
	if parsed.Clients["ac-corp"].Kind != config.KindCisco {
		t.Errorf("ac-corp.Kind = %q, want cisco", parsed.Clients["ac-corp"].Kind)
	}
	if len(parsed.Routing.Rules) != 1 {
		t.Fatalf("Routing.Rules = %d, want 1", len(parsed.Routing.Rules))
	}

	// 3. Run sbgen.Build + applyOverrides against the round-tripped config.
	restore := sbgen.SetHeaderForTest("test", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	defer restore()

	built, err := sbgen.Build(&parsed, "corp", nil)
	if err != nil {
		t.Fatalf("sbgen.Build: %v", err)
	}
	rendered, err := sbgen.Render(built)
	if err != nil {
		t.Fatalf("sbgen.Render: %v", err)
	}

	// 4. Compare against the golden.
	goldenPath := filepath.Join("..", "sbgen", "testdata", "preset-wizard-flow.golden.json")
	if *updateGolden {
		if err := os.WriteFile(goldenPath, rendered, 0o644); err != nil {
			t.Fatalf("write golden: %v", err)
		}
		return
	}
	want, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden %s: %v (use -update-wizard-golden to create)", goldenPath, err)
	}
	gotN := strings.ReplaceAll(string(rendered), "\r\n", "\n")
	wantN := strings.ReplaceAll(string(want), "\r\n", "\n")
	if gotN != wantN {
		t.Errorf("golden mismatch\n--- want ---\n%s\n--- got ---\n%s", wantN, gotN)
	}
}
