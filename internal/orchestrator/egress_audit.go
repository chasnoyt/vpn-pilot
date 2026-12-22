package orchestrator

import (
	"context"
	"fmt"
	"time"

	"singbox-watchdog/internal/egressaudit"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/logger"
)

func (o *Orchestrator) startEgressAuditLoop(ctx context.Context, profile string) chan<- string {
	if o.cfg() == nil || !o.cfg().Security.EgressAudit.Enabled {
		return nil
	}
	updates := make(chan string, 1)
	interval := o.cfg().Security.EgressAudit.Interval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		active := profile
		state := newEgressAuditState()
		emit := func() {
			if o.uplinkOffline() {
				return // see uplink_gate.go
			}
			findings := egressaudit.Run(ctx, o.cfg(), active)
			o.emitEgressAuditFindings(findings, state)
		}
		emit()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		uw := o.newUplinkWatch()
		uplinkCh := uw.arm()
		for {
			select {
			case <-ctx.Done():
				return
			case p := <-updates:
				if p != "" {
					active = p
				}
				emit()
			case <-ticker.C:
				emit()
			case <-uplinkCh:
				if uw.resumed() {
					emit()
				}
				uplinkCh = uw.arm()
			}
		}
	}()
	return updates
}

type egressAuditState struct {
	notified map[string]string
}

func newEgressAuditState() *egressAuditState {
	return &egressAuditState{notified: map[string]string{}}
}

func (o *Orchestrator) emitEgressAuditFindings(findings []events.ConfigFinding, state *egressAuditState) {
	current := map[string]events.ConfigFinding{}
	for _, f := range findings {
		if f.Level < 1 {
			continue
		}
		key := egressAuditFindingKey(f)
		current[key] = f
		if state.notified[key] == f.Message {
			continue
		}
		state.notified[key] = f.Message
		o.emitRuntimeAlert(f)
		logger.Forward(o.log, o.bus, events.LvlWarn, events.SrcSupervisor, f.Client,
			"egress audit observed unknown outbound endpoint(s): "+f.Message)
	}
	for key, last := range state.notified {
		if _, ok := current[key]; ok {
			continue
		}
		f := egressAuditClearFinding(key)
		state.notified[key] = f.Message
		if last == f.Message {
			continue
		}
		o.emitRuntimeAlert(f)
		logger.Forward(o.log, o.bus, events.LvlInfo, events.SrcSupervisor, f.Client,
			"egress audit warning cleared for "+f.Client)
	}
}

func egressAuditFindingKey(f events.ConfigFinding) string {
	return f.Field + "\x00" + f.Client
}

func egressAuditClearFinding(key string) events.ConfigFinding {
	field, client := splitEgressAuditKey(key)
	if field == "" {
		field = "security.egress_audit"
	}
	msg := "egress audit warning cleared"
	if client != "" {
		msg = fmt.Sprintf("%s egress audit warning cleared", client)
	}
	return events.ConfigFinding{
		Level:      0,
		Field:      field,
		Client:     client,
		Message:    msg,
		Suggestion: "observed outbound endpoints now match the audit allowlist or no audited connection is currently established",
	}
}

func splitEgressAuditKey(key string) (string, string) {
	for i, r := range key {
		if r == '\x00' {
			return key[:i], key[i+1:]
		}
	}
	return key, ""
}
