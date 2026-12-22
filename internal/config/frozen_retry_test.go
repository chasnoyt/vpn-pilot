package config

import (
	"testing"
	"time"
)

func TestLoad_FrozenRetryMaxDefaultsToAnHour(t *testing.T) {
	exe := execPath(t)
	cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
`))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Supervisor.FrozenRetryMax != DefaultFrozenRetryMax {
		t.Fatalf("default frozen_retry_max = %s, want %s", cfg.Supervisor.FrozenRetryMax, DefaultFrozenRetryMax)
	}
}

func TestLoad_FrozenRetryMaxParsesCapAndOptOut(t *testing.T) {
	exe := execPath(t)
	for raw, want := range map[string]time.Duration{"30m": 30 * time.Minute, "-1s": -time.Second} {
		cfg, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
supervisor:
  frozen_retry_max: `+raw+`
`))
		if err != nil {
			t.Fatalf("Load(%s): %v", raw, err)
		}
		if cfg.Supervisor.FrozenRetryMax != want {
			t.Fatalf("frozen_retry_max %s = %s, want %s", raw, cfg.Supervisor.FrozenRetryMax, want)
		}
	}
}

// A positive cap below the series' 1-minute unit would make every wait equal
// the cap — a tight retry loop under a "frozen" label.
func TestLoad_FrozenRetryMaxRejectsSubMinuteCap(t *testing.T) {
	exe := execPath(t)
	if _, _, err := Load(writeYAML(t, `singbox:
  path: "`+exe+`"
  config_mode: auto
supervisor:
  frozen_retry_max: 10s
`)); err == nil {
		t.Fatal("expected an error for supervisor.frozen_retry_max below 1m")
	}
}
