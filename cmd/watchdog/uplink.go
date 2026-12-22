package main

import (
	"context"
	"strings"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
	"singbox-watchdog/internal/process"
	"singbox-watchdog/internal/uplink"
)

// newUplinkMonitor builds the internet-uplink verdict (supervisor.offline_gate)
// from the startup snapshot. Excluded from "uplink" candidates: the sing-box
// TUN and every configured client adapter across all profiles — exclusion only
// ever turns a would-be "online" into "keep looking", so a stale set after a
// reload can at worst keep the legacy behaviour, never pause work wrongly.
func newUplinkMonitor(cfg *config.Config, log zerolog.Logger, bus *events.Bus) *uplink.Monitor {
	var exclude []string
	if t := strings.TrimSpace(cfg.SingBox.TUNInterface); t != "" {
		exclude = append(exclude, t)
	}
	for _, c := range cfg.Clients {
		if a := strings.TrimSpace(c.Adapter); a != "" {
			exclude = append(exclude, a)
		}
	}
	return uplink.New(uplink.Options{
		Mode:    uplink.Mode(cfg.Supervisor.OfflineGate),
		Exclude: exclude,
		Log: func(level, msg string) {
			lvl := events.LvlInfo
			switch level {
			case "warn":
				lvl = events.LvlWarn
			case "error":
				lvl = events.LvlError
			}
			logger.Forward(log, bus, lvl, events.SrcSupervisor, "", msg)
		},
		// The process-wide kernel notification source (B81); a second
		// NotifyIpInterfaceChange registration would race its demuxer.
		Events: func(ctx context.Context) (<-chan struct{}, error) {
			raw, err := process.SubscribeRawAdapterEvents(ctx)
			if err != nil {
				return nil, err
			}
			out := make(chan struct{}, 1)
			go func() {
				defer close(out)
				for range raw {
					select {
					case out <- struct{}{}:
					default: // one pending wake is enough
					}
				}
			}()
			return out, nil
		},
	})
}
