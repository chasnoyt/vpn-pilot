package main

import (
	"fmt"
	"strings"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/wizard"
)

// firstRunAutoStart bootstraps a default auto-config config.yaml and starts
// the routing supervisor without requiring the wizard. With no clients or
// profiles yet, auto-mode sbgen emits a direct-only sing-box config so the
// bundled sing-box can start immediately as the routing owner. First-start
// discovery keeps routing.default pinned to direct so discovered clients are
// monitored underlays, not an implicit default outbound.
// The wizard remains accessible via [w] in the TUI to add VPN Clients,
// routing, and DNS.
func firstRunAutoStart(cfgPath string) error {
	cfg := firstRunConfig()
	// No startup menu on a fresh install: there is exactly one config and it
	// does not exist yet — the first-start screen owns this path.
	return runNormal(cfg, cfgPath, false, false, nil, true, startupPickOptions{})
}

func firstRunConfig() *config.Config {
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:      config.SingBoxConfigModeAuto,
			EffectivePath:   config.DefaultEffectivePath,
			TUNInterface:    config.DefaultTUNInterface,
			TUNStrictRoute:  config.BoolPtr(true),
			Cleanup:         config.CleanupAuto,
			LogLevel:        config.SingBoxLogInfo,
			PacketLogPolicy: config.PacketLogDrop,
			DNSLogPolicy:    config.DNSLogDrop,
		},
		Supervisor: config.Supervisor{
			ShutdownTimeout: 15 * time.Second,
			MaxRestarts:     10,
			RestartWindow:   5 * time.Minute,
		},
		Logging: config.Logging{
			File:       "./watchdog.log",
			MaxSizeMB:  5,
			MaxBackups: 5,
		},
		Routing: config.Routing{
			AutoBootstrap: true,
			Default:       "direct",
		},
		// The direct-egress canary is on from the first start (B135): it is the
		// only probe that dials plain TCP past the proxy, so without it the
		// whole "an app ignores the proxy / the underlay is dead" class is
		// unobservable — the shape that let a dead TUN TCP plane live for 13
		// days with the pilot silent. Cost is one dial per 5 minutes,
		// read-only: it never blocks traffic and never restarts a client.
		Egress: config.Egress{
			Direct: config.EgressDirect{Enabled: true},
		},
	}
	if p := config.ResolveBundledSingBox(); p != "" {
		cfg.SingBox.Path = p
	} else {
		// Binary not present yet; write the expected install location so
		// config.yaml is self-documenting. Doctor will flag the missing file.
		cfg.SingBox.Path = config.DefaultSingBoxPath()
	}
	return cfg
}

func isOnboardingEmptyConfig(cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	return len(cfg.Clients) == 0 && len(cfg.Profiles) == 0 && strings.TrimSpace(cfg.DefaultProfile) == ""
}

func initializeFirstStartConfig(cfg *config.Config, cfgPath string, selectedClients []string) (wizard.AutoInitSummary, string, error) {
	discover := func(cfg *config.Config) wizard.AutoInitSummary {
		if selectedClients != nil {
			return wizard.AutoDiscoverSelected(cfg, selectedClients)
		}
		return wizard.AutoDiscoverValid(cfg)
	}
	return initializeFirstStartConfigWithDiscovery(cfg, cfgPath, discover)
}

func initializeFirstStartConfigWithDiscovery(cfg *config.Config, cfgPath string, discover func(*config.Config) wizard.AutoInitSummary) (wizard.AutoInitSummary, string, error) {
	normalizeFirstStartConfig(cfg)
	summary := discover(cfg)
	backupPath, err := wizard.Save(cfg, cfgPath)
	if err != nil {
		return summary, backupPath, fmt.Errorf("write initialized config: %w", err)
	}
	return summary, backupPath, nil
}

func normalizeFirstStartConfig(cfg *config.Config) {
	defaults := firstRunConfig()
	if cfg.SingBox.Path == "" {
		cfg.SingBox.Path = defaults.SingBox.Path
	}
	cfg.SingBox.ConfigMode = config.SingBoxConfigModeAuto
	cfg.SingBox.Config = ""
	if cfg.SingBox.EffectivePath == "" {
		cfg.SingBox.EffectivePath = defaults.SingBox.EffectivePath
	}
	if cfg.SingBox.TUNInterface == "" {
		cfg.SingBox.TUNInterface = defaults.SingBox.TUNInterface
	}
	if cfg.SingBox.TUNStrictRoute == nil {
		cfg.SingBox.TUNStrictRoute = defaults.SingBox.TUNStrictRoute
	}
	if cfg.SingBox.Cleanup == "" {
		cfg.SingBox.Cleanup = defaults.SingBox.Cleanup
	}
	if cfg.SingBox.LogLevel == "" {
		cfg.SingBox.LogLevel = defaults.SingBox.LogLevel
	}
	if cfg.SingBox.PacketLogPolicy == "" {
		cfg.SingBox.PacketLogPolicy = defaults.SingBox.PacketLogPolicy
	}
	if cfg.SingBox.DNSLogPolicy == "" {
		cfg.SingBox.DNSLogPolicy = defaults.SingBox.DNSLogPolicy
	}
	if cfg.Supervisor.ShutdownTimeout == 0 {
		cfg.Supervisor.ShutdownTimeout = defaults.Supervisor.ShutdownTimeout
	}
	if cfg.Supervisor.MaxRestarts == 0 {
		cfg.Supervisor.MaxRestarts = defaults.Supervisor.MaxRestarts
	}
	if cfg.Supervisor.RestartWindow == 0 {
		cfg.Supervisor.RestartWindow = defaults.Supervisor.RestartWindow
	}
	if cfg.Logging.File == "" {
		cfg.Logging = defaults.Logging
	}
	if strings.TrimSpace(cfg.Routing.Default) == "" {
		cfg.Routing.Default = defaults.Routing.Default
	}
	cfg.Routing.AutoBootstrap = true
}
