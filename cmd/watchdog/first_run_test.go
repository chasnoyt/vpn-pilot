package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/sbgen"
	"singbox-watchdog/internal/wizard"
)

func TestFirstRunConfig_UsesAutoBootstrap(t *testing.T) {
	cfg := firstRunConfig()

	if cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		t.Fatalf("ConfigConfigMode = %q, want auto", cfg.SingBox.ConfigMode)
	}
	if cfg.SingBox.Config != "" {
		t.Errorf("auto first-run config should not set manual config, got %q", cfg.SingBox.Config)
	}
	if cfg.SingBox.EffectivePath != config.DefaultEffectivePath {
		t.Errorf("EffectivePath = %q, want %q", cfg.SingBox.EffectivePath, config.DefaultEffectivePath)
	}
	if cfg.SingBox.TUNInterface != config.DefaultTUNInterface {
		t.Errorf("TUNInterface = %q, want %q", cfg.SingBox.TUNInterface, config.DefaultTUNInterface)
	}
	if cfg.SingBox.TUNStrictRoute == nil || !*cfg.SingBox.TUNStrictRoute {
		t.Fatalf("TUNStrictRoute = %v, want true for first-start", cfg.SingBox.TUNStrictRoute)
	}
	if cfg.SingBox.PacketLogPolicy != config.PacketLogDrop {
		t.Errorf("PacketLogPolicy = %q, want %q", cfg.SingBox.PacketLogPolicy, config.PacketLogDrop)
	}
	if cfg.SingBox.DNSLogPolicy != config.DNSLogDrop {
		t.Errorf("DNSLogPolicy = %q, want %q", cfg.SingBox.DNSLogPolicy, config.DNSLogDrop)
	}
	if cfg.Routing.Default != "direct" {
		t.Errorf("Routing.Default = %q, want safe direct default", cfg.Routing.Default)
	}
	if !cfg.Routing.AutoBootstrap {
		t.Error("Routing.AutoBootstrap = false, want true for first-start")
	}
	if len(cfg.Clients) != 0 || len(cfg.Profiles) != 0 || cfg.DefaultProfile != "" {
		t.Errorf("fresh bootstrap should not invent clients/profiles: clients=%d profiles=%d default=%q",
			len(cfg.Clients), len(cfg.Profiles), cfg.DefaultProfile)
	}
}

func TestNormalizeFirstStartConfig_ConvertsManualButKeepsCustomSingBoxPath(t *testing.T) {
	cfg := &config.Config{
		SingBox: config.SingBox{
			Path:       `C:\tools\sing-box.exe`,
			ConfigMode: config.SingBoxConfigModeManual,
			Config:     `.\singbox.config.json`,
		},
	}

	normalizeFirstStartConfig(cfg)

	if cfg.SingBox.Path != `C:\tools\sing-box.exe` {
		t.Errorf("SingBox.Path = %q, want custom path preserved", cfg.SingBox.Path)
	}
	if cfg.SingBox.ConfigMode != config.SingBoxConfigModeAuto {
		t.Errorf("ConfigMode = %q, want auto", cfg.SingBox.ConfigMode)
	}
	if cfg.SingBox.Config != "" {
		t.Errorf("manual config path should be cleared in auto mode, got %q", cfg.SingBox.Config)
	}
	if cfg.Routing.Default != "direct" {
		t.Errorf("Routing.Default = %q, want safe direct default", cfg.Routing.Default)
	}
	if !cfg.Routing.AutoBootstrap {
		t.Error("Routing.AutoBootstrap = false, want true")
	}
	if cfg.SingBox.TUNStrictRoute == nil || !*cfg.SingBox.TUNStrictRoute {
		t.Fatalf("TUNStrictRoute = %v, want true", cfg.SingBox.TUNStrictRoute)
	}
}

func TestInitializeFirstStartConfig_KeepsSafeDirectAfterDiscovery(t *testing.T) {
	cfg := firstRunConfig()
	path := filepath.Join(t.TempDir(), "config.yaml")

	summary, _, err := initializeFirstStartConfigWithDiscovery(cfg, path, func(cfg *config.Config) wizard.AutoInitSummary {
		cfg.Clients = map[string]config.ClientSpec{
			"karing": {
				RunBy:     config.RunByUser,
				Type:      config.TypeProxy,
				Kind:      config.KindKaring,
				Port:      3067,
				WaitForUp: 10 * time.Second,
			},
		}
		cfg.Profiles = map[string][]string{"default": []string{"karing"}}
		cfg.DefaultProfile = "default"
		return wizard.AutoInitSummary{Clients: []string{"karing"}}
	})
	if err != nil {
		t.Fatalf("initializeFirstStartConfigWithDiscovery failed: %v", err)
	}
	if len(summary.Clients) != 1 {
		t.Fatalf("summary.Clients = %v, want one discovered client", summary.Clients)
	}
	if cfg.Routing.Default != "direct" {
		t.Fatalf("Routing.Default = %q, want direct after first-start discovery", cfg.Routing.Default)
	}

	built, err := sbgen.Build(cfg, cfg.DefaultProfile, nil)
	if err != nil {
		t.Fatalf("sbgen.Build failed: %v", err)
	}
	route, ok := built["route"].(map[string]any)
	if !ok {
		t.Fatalf("route block missing or wrong type: %#v", built["route"])
	}
	if route["final"] != "direct" {
		t.Fatalf("route.final = %v, want direct", route["final"])
	}

	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read saved config: %v", err)
	}
	if !strings.Contains(string(saved), "default: direct") {
		t.Fatalf("saved config should keep routing.default direct:\n%s", saved)
	}
}

func TestWatchPreflightCommands_ForwardsFirstStartContinue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmds := events.NewCommands()
	ready := make(chan []string, 1)
	done := watchPreflightCommands(ctx, cmds, cancel, ready, nil)
	defer close(done)

	cmds.In <- events.CmdContinueFirstStart{SelectedClients: []string{"karing"}}

	select {
	case got := <-ready:
		if len(got) != 1 || got[0] != "karing" {
			t.Fatalf("SelectedClients = %v, want [karing]", got)
		}
	case <-time.After(time.Second):
		t.Fatal("CmdContinueFirstStart should unblock first-start wait")
	}
}

// B135: a fresh install must come with the direct-egress canary armed — it is
// the only probe that sees the "app ignores the proxy / underlay is dead"
// class, and it has to survive the wizard write that first-start performs.
func TestFirstRunConfig_ArmsTheDirectEgressCanaryAndItSurvivesTheSave(t *testing.T) {
	cfg := firstRunConfig()
	if !cfg.Egress.Direct.Enabled {
		t.Fatal("first-run config leaves egress.direct disabled; the proxy-bypass class would be unobservable out of the box")
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if _, err := wizard.Save(cfg, path); err != nil {
		t.Fatalf("wizard.Save: %v", err)
	}
	back, _, err := config.Load(path)
	if err != nil {
		t.Fatalf("reload first-run config: %v", err)
	}
	if !back.Egress.Direct.Enabled {
		data, _ := os.ReadFile(path)
		t.Fatalf("egress.direct did not survive the first-start save:\n%s", data)
	}
}
