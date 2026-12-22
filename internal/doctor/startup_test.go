package doctor

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/egress"
	"singbox-watchdog/internal/tunprobe"
	"singbox-watchdog/internal/vpnconfig"
)

func TestRunReusesSnapshotsButRefreshesNextRun(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Routing.AutoBootstrap = true
	cfg.Probes.Enabled = true
	cfg.Probes.DiscoverFromVPNConfigs = true
	cfg.Clients["proxy1"] = config.ClientSpec{Type: config.TypeProxy, RunBy: config.RunByUser, Port: 10808}
	cfg.Clients["proxy2"] = config.ClientSpec{Type: config.TypeProxy, RunBy: config.RunByUser, Port: 10809}
	cfg.Profiles[cfg.DefaultProfile] = append(cfg.Profiles[cfg.DefaultProfile], "proxy1", "proxy2")
	sys := stubSystem()
	var adapters, ports, profiles atomic.Int32
	readAdapters, readPorts := sys.Adapters, sys.ListeningPorts
	sys.Adapters = func() []discover.Adapter { adapters.Add(1); return readAdapters() }
	sys.ListeningPorts = func() []discover.Port { ports.Add(1); return readPorts() }
	sys.VPNProfiles = func() []vpnconfig.Profile { profiles.Add(1); return nil }
	// Make a second goroutine consume the same adapter snapshot.
	sys.TUNPlane = func(context.Context, string, time.Duration) tunprobe.Result { return tunprobe.Result{} }
	for run := int32(1); run <= 2; run++ {
		Run(cfg, sys, "")
		if adapters.Load() != run || ports.Load() != run || profiles.Load() != run {
			t.Fatalf("run %d: reads adapters=%d ports=%d profiles=%d", run, adapters.Load(), ports.Load(), profiles.Load())
		}
	}
}

func TestRunOverlapsNetworkWaitsAndKeepsFindingOrder(t *testing.T) {
	cfg := happyAutoConfig()
	cfg.Egress.Direct.Enabled = true
	sys := stubSystem()
	directStarted, tunStarted, localChecked := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var timedOut atomic.Bool
	wait := func(ch <-chan struct{}) {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			timedOut.Store(true)
		}
	}
	sys.DirectProbe = func(context.Context, string, time.Duration) egress.DirectResult {
		close(directStarted)
		wait(tunStarted)
		wait(localChecked)
		return egress.DirectResult{DNSOK: true, TCPOK: true}
	}
	sys.TUNPlane = func(context.Context, string, time.Duration) tunprobe.Result {
		close(tunStarted)
		wait(directStarted)
		wait(localChecked)
		return tunprobe.Result{UDPOK: true}
	}
	var marked atomic.Bool
	sys.FileExists = func(string) bool {
		if marked.CompareAndSwap(false, true) {
			wait(directStarted)
			wait(tunStarted)
			close(localChecked)
		}
		return true
	}
	got := Run(cfg, sys, "")
	if timedOut.Load() {
		t.Fatal("network waits and local checks did not overlap")
	}
	if len(got) < 2 || got[len(got)-2].Field != "egress.direct" || got[len(got)-1].Field != "tun.tcp" {
		t.Fatalf("unstable probe finding order: %+v", got)
	}
}
