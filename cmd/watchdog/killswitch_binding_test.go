package main

import (
	"context"
	"testing"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/killswitch"
)

type recordingApplier struct{ applied []killswitch.Settings }

func (r *recordingApplier) Apply(_ context.Context, s killswitch.Settings) {
	r.applied = append(r.applied, s)
}

func killswitchCfg(cidrs ...string) *config.Config {
	cfg := &config.Config{SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto}}
	if len(cidrs) > 0 {
		cfg.Routing.Rules = []config.RouteRule{{Match: config.RouteMatch{IPCidr: cidrs}, Outbound: "tag:exit", Killswitch: true}}
	}
	return cfg
}

// The startup pass runs even for a config that marks nothing (so a rule left
// by an earlier config is removed); a switch reapplies only when the
// networks changed.
func TestKillswitchBinding_PrimesAlwaysRebindsOnChange(t *testing.T) {
	ctx := context.Background()
	rec := &recordingApplier{}
	b := killswitchBinding(rec, "172.19.0.1/30", func(string, string) {})

	b.prime(ctx, killswitchCfg(), "p")
	if len(rec.applied) != 1 || len(rec.applied[0].Endpoints) != 0 {
		t.Fatalf("prime on an unmarked config: applied %+v, want one empty settings", rec.applied)
	}
	if changed, _ := b.rebind(ctx, killswitchCfg(), "q"); changed || len(rec.applied) != 1 {
		t.Fatalf("same (empty) settings must not reapply: changed=%v applied=%d", changed, len(rec.applied))
	}
	if changed, _ := b.rebind(ctx, killswitchCfg("192.0.2.10/32"), "p"); !changed || len(rec.applied) != 2 || rec.applied[1].Endpoints[0] != "192.0.2.10/32" {
		t.Fatalf("new network must reapply: changed=%v applied=%+v", changed, rec.applied)
	}
	if changed, _ := b.rebind(ctx, killswitchCfg("192.0.2.10/32"), "q"); changed || len(rec.applied) != 2 {
		t.Fatalf("a profile switch with the same networks must not reapply: changed=%v applied=%d", changed, len(rec.applied))
	}
}

func TestKillswitchBinding_BadTUNAddressLogsAndLeavesNoLocalRange(t *testing.T) {
	rec := &recordingApplier{}
	var logged []string
	b := killswitchBinding(rec, "not-a-cidr", func(_, msg string) { logged = append(logged, msg) })
	b.prime(context.Background(), killswitchCfg("192.0.2.10/32"), "p")
	if len(logged) != 1 || len(rec.applied) != 1 || rec.applied[0].LocalIP != "" {
		t.Fatalf("logged %q, applied %+v", logged, rec.applied)
	}
}
