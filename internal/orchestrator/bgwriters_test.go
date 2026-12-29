package orchestrator

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/sbgen"
)

// Run must not return while a dynamic-bypass pass is still on its way to the
// rule-set file. Before the join, TestRun_HotSwitchFallsBackToRestartWhenFlipFails
// failed 6 of 150 runs with "TempDir RemoveAll cleanup: ... The directory is
// not empty"; every leftover directory held pilot-dns-resolvers.rules.json,
// written by the first resolver pass after Run had returned.
func TestRun_JoinsTheBypassPassBeforeReturning(t *testing.T) {
	prev := collectResolversFn
	t.Cleanup(func() { collectResolversFn = prev })
	entered := make(chan struct{})
	var once sync.Once
	collectResolversFn = func() ([]netip.Addr, error) {
		once.Do(func() { close(entered) })
		time.Sleep(500 * time.Millisecond) // still scanning when Run is stopped
		return []netip.Addr{netip.MustParseAddr("192.0.2.53")}, nil
	}

	cfg := hotAutoCfg(t, t.TempDir())
	bus := events.NewBus()
	defer drainBus(bus)()
	o := New(cfg, bus, events.NewCommands(), zerolog.Nop())
	o.activatorFactory = func(name string, _ config.ClientSpec, _ config.Supervisor) (activator.Activator, error) {
		return newMockActivator(name, nil, nil), nil
	}
	o.singBoxActivatorFactory = func(_, _ string) activator.Activator { return newStartSignalActivator("sing-box") }
	o.clashFactory = func() clashSelectorClient { return &fakeSelectorClient{now: "ovpn"} }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- o.Run(ctx) }()
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the resolver pass never started")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after cancel")
	}

	body, err := os.ReadFile(sbgen.DNSResolverRuleSetPath(cfg))
	if err != nil {
		t.Fatalf("read resolver rule-set: %v", err)
	}
	if !strings.Contains(string(body), "192.0.2.53/32") {
		t.Fatalf("Run returned before the resolver pass wrote its file; file now:\n%s", body)
	}
}
