package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/sbgen"
)

// fallbackHarness builds an orchestrator whose one watched tunnel client
// carries an on_down fallback (extra outbound + public resolver) and a corp
// resolver behind it. The config is complete before the snapshot is
// published — nothing mutates it afterwards (B119).
func fallbackHarness(t *testing.T, egress string, start activator.State) (*Orchestrator, *stateActivator, *perTagSelectorClient, *failClosedState) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		SingBox: config.SingBox{
			ConfigMode:    config.SingBoxConfigModeAuto,
			EffectivePath: filepath.Join(dir, "out.json"),
			Overrides:     config.Overrides{ExtraOutbounds: []map[string]any{{"type": "direct", "tag": "ru-exit"}}},
		},
		Clients: map[string]config.ClientSpec{
			"ovpn": {
				RunBy: config.RunByUser, Type: config.TypeTunnel, Adapter: "OpenVPN TAP-Windows6",
				OnDown: config.ClientOnDown{Outbound: "tag:ru-exit", DNS: "public"},
			},
		},
		Profiles:       map[string][]string{"p": {"ovpn"}},
		DefaultProfile: "p",
		Routing:        config.Routing{OnClientDown: config.OnClientDownBlock, Default: egress},
		DNS: config.DNS{
			Servers: []config.DNSServer{
				{Tag: "public", Address: "https://1.1.1.1/dns-query", Detour: "direct"},
				{Tag: "corp", Address: "192.0.2.52", Detour: "via:ovpn"},
			},
			Rules: []config.DNSRule{{DomainSuffix: []string{".corp.example"}, Server: "corp"}},
		},
	}
	// No seeding on purpose: the guard writes a missing rule-set file itself
	// (compare-before-write against a read error), the same way it corrects a
	// file a regen or hand edit reset.
	act := &stateActivator{st: start}
	fake := newPerTagSelectorClient(map[string]string{sbgen.FailClosedSelectorTag("ovpn"): "ovpn"})
	o := &Orchestrator{
		cfgPtr:           newConfigSnapshot(cfg),
		bus:              events.NewBus(),
		log:              zerolog.Nop(),
		clashFactory:     func() clashSelectorClient { return fake },
		proxyTransitions: newProxyTransitionTracker(),
	}
	o.setUnderlayClients([]clientEntry{{name: "ovpn", a: act}})
	return o, act, fake, newFailClosedState("p")
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(b)
}

// A confirmed-down client with a fallback flips to the fallback exit, not to
// block, and its DNS fallback set arms in the same tick; both reverse on the
// first Up. The debounce is unchanged: one down tick moves nothing.
func TestFailClosed_FallbackFlipsSelectorAndArmsDNSTogether(t *testing.T) {
	o, act, fake, state := fallbackHarness(t, "direct", activator.StateUp)
	tag := sbgen.FailClosedSelectorTag("ovpn")
	dnsPath := sbgen.FailClosedDNSFallbackRuleSetPath(o.cfg(), "ovpn")
	ctx := context.Background()

	act.set(activator.StateDown)
	o.assertFailClosed(ctx, state)
	if got := fake.member(tag); got != "ovpn" {
		t.Fatalf("after one down tick selector = %q, want ovpn (debounce)", got)
	}
	if got := readFile(t, dnsPath); got != string(sbgen.FailClosedDNSFallbackRuleSetDisarmed) {
		t.Fatalf("DNS fallback armed before the verdict was confirmed: %q", got)
	}

	o.assertFailClosed(ctx, state)
	if got := fake.member(tag); got != "ru-exit" {
		t.Fatalf("after %d down ticks selector = %q, want ru-exit (the fallback, not block)", failClosedConfirmTicks, got)
	}
	if got := readFile(t, dnsPath); !strings.Contains(got, `".corp.example"`) {
		t.Fatalf("DNS fallback not armed with the corp suffix: %q", got)
	}

	writes := fake.writes(tag)
	o.assertFailClosed(ctx, state)
	if fake.writes(tag) != writes {
		t.Errorf("steady-down client re-flipped every tick (writes %d -> %d)", writes, fake.writes(tag))
	}

	act.set(activator.StateUp)
	o.assertFailClosed(ctx, state)
	if got := fake.member(tag); got != "ovpn" {
		t.Fatalf("selector = %q after Up, want ovpn", got)
	}
	if got := readFile(t, dnsPath); got != string(sbgen.FailClosedDNSFallbackRuleSetDisarmed) {
		t.Fatalf("DNS fallback still armed after Up: %q", got)
	}
}

// The terminal drop layer exists to pace the reject storm of an egress that
// has nowhere to go. An egress that fell back to another exit keeps flowing,
// so the drop rule-set must stay disarmed.
func TestFailClosed_EgressWithFallbackDoesNotArmDropRuleSet(t *testing.T) {
	o, act, fake, state := fallbackHarness(t, "via:ovpn", activator.StateUp)
	tag := sbgen.FailClosedSelectorTag("ovpn")
	dropPath := sbgen.FailClosedRuleSetPath(o.cfg())
	ctx := context.Background()

	act.set(activator.StateDown)
	for i := 0; i < failClosedConfirmTicks+1; i++ {
		o.assertFailClosed(ctx, state)
	}
	if got := fake.member(tag); got != "ru-exit" {
		t.Fatalf("selector = %q, want ru-exit", got)
	}
	if got := readFile(t, dropPath); got != string(sbgen.FailClosedRuleSetDisarmed) {
		t.Fatalf("drop rule-set armed although the egress fell back to ru-exit: %q", got)
	}
}
