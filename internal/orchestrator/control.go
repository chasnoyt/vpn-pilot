package orchestrator

import (
	"context"
	"fmt"
	"strings"

	"singbox-watchdog/internal/control"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

func (o *Orchestrator) penalizeCompetingMetrics(ctx context.Context, profile string, metric int) {
	if metric <= 0 {
		metric = control.DefaultCompetingMetric
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("control action: set competing VPN-like interface metrics to %d", metric))
	result, err := control.PenalizeCompetingTUNMetrics(ctx, o.cfg(), profile, metric)
	if err != nil {
		logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, "",
			"control action failed: "+err.Error())
		return
	}
	if len(result.Changes) == 0 {
		msg := "control action complete: no competing VPN-like metrics needed adjustment"
		if len(result.Skipped) > 0 {
			msg = "control action complete: " + strings.Join(result.Skipped, "; ")
		}
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "", msg)
		o.emitDoctorFindings(profile)
		return
	}
	parts := make([]string, 0, len(result.Changes))
	for _, change := range result.Changes {
		parts = append(parts, fmt.Sprintf("%s/%s ifIndex=%d %d->%d",
			change.InterfaceAlias, change.AddressFamily, change.InterfaceIndex, change.OldMetric, change.NewMetric))
	}
	logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
		"control action changed interface metrics: "+strings.Join(parts, "; "))
	o.emitDoctorFindings(profile)
}

func (o *Orchestrator) restoreCompetingMetrics(ctx context.Context, profile string, threshold int) {
	if threshold <= 0 {
		threshold = control.DefaultCompetingMetric
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		fmt.Sprintf("control action: restore AutomaticMetric on VPN-like interfaces (threshold=%d)", threshold))
	result, err := control.RestoreCompetingTUNMetrics(ctx, o.cfg(), profile, threshold)
	if err != nil {
		logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, "",
			"control action failed: "+err.Error())
		return
	}
	if len(result.Changes) == 0 {
		msg := "control action complete: no penalized VPN-like interfaces need restoring"
		if len(result.Skipped) > 0 {
			msg = "control action complete: " + strings.Join(result.Skipped, "; ")
		}
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "", msg)
		o.emitDoctorFindings(profile)
		return
	}
	parts := make([]string, 0, len(result.Changes))
	for _, change := range result.Changes {
		parts = append(parts, fmt.Sprintf("%s/%s ifIndex=%d %d->auto",
			change.InterfaceAlias, change.AddressFamily, change.InterfaceIndex, change.OldMetric))
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		"control action restored automatic metrics: "+strings.Join(parts, "; "))
	o.emitDoctorFindings(profile)
}

func (o *Orchestrator) disableCompetingProxyTUNAdapters(ctx context.Context, profile string) {
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		"control action: disable active proxy-client TUN adapters")
	result, err := control.DisableCompetingProxyTUNAdapters(ctx, o.cfg(), profile)
	if err != nil {
		logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, "",
			"control action failed: "+err.Error())
		return
	}
	if len(result.Changes) == 0 {
		msg := "control action complete: no active proxy-client TUN adapters need disabling"
		if len(result.Skipped) > 0 {
			msg = "control action complete: " + strings.Join(result.Skipped, "; ")
		}
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "", msg)
		o.emitDoctorFindings(profile)
		return
	}
	parts := make([]string, 0, len(result.Changes))
	for _, change := range result.Changes {
		parts = append(parts, fmt.Sprintf("%s client=%s status=%s",
			change.InterfaceAlias, change.Client, change.Status))
	}
	logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, "",
		"control action disabled proxy-client TUN adapters: "+strings.Join(parts, "; "))
	o.emitDoctorFindings(profile)
}

func (o *Orchestrator) enableDisabledProxyTUNAdapters(ctx context.Context, profile string) {
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		"control action: enable disabled proxy-client TUN adapters")
	result, err := control.EnableDisabledProxyTUNAdapters(ctx, o.cfg(), profile)
	if err != nil {
		logger.Forward(o.log, o.bus, events.LvlError, events.SrcSupervisor, "",
			"control action failed: "+err.Error())
		return
	}
	if len(result.Changes) == 0 {
		msg := "control action complete: no disabled proxy-client TUN adapters need enabling"
		if len(result.Skipped) > 0 {
			msg = "control action complete: " + strings.Join(result.Skipped, "; ")
		}
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "", msg)
		o.emitDoctorFindings(profile)
		return
	}
	parts := make([]string, 0, len(result.Changes))
	for _, change := range result.Changes {
		parts = append(parts, fmt.Sprintf("%s client=%s status=%s",
			change.InterfaceAlias, change.Client, change.Status))
	}
	logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, "",
		"control action enabled proxy-client TUN adapters: "+strings.Join(parts, "; "))
	o.emitDoctorFindings(profile)
}
