package doctor

import (
	"context"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/tunprobe"
	"singbox-watchdog/internal/winnet"
)

const testTUNIface = "singbox-master-tun"

func tunTCPConfig() *config.Config {
	cfg := &config.Config{}
	cfg.SingBox.TUNInterface = testTUNIface
	cfg.EgressBridge.Listen = "127.0.0.1:18080"
	return cfg
}

func tunAdapters(up bool) func() []discover.Adapter {
	return func() []discover.Adapter {
		return []discover.Adapter{
			{Name: "Wi-Fi", Description: "Intel Wireless", Up: true},
			{Name: testTUNIface, Description: "sing-tun Tunnel", Up: up},
		}
	}
}

func tunSystem(res tunprobe.Result, adapterUp bool, calls *int) System {
	return System{
		Adapters: tunAdapters(adapterUp),
		TUNPlane: func(context.Context, string, time.Duration) tunprobe.Result {
			if calls != nil {
				*calls++
			}
			return res
		},
	}
}

func TestCheckTUNTCPPlane_UDPAliveTCPDeadWarns(t *testing.T) {
	res := tunprobe.Result{Peer: "172.19.0.2", UDPOK: true, Cause: tunprobe.CauseTimeout}
	got := checkTUNTCPPlane(tunTCPConfig(), tunSystem(res, true, nil))
	if len(got) != 1 {
		t.Fatalf("want 1 finding, got %d", len(got))
	}
	f := got[0]
	if f.Level != LevelWarn || f.Field != "tun.tcp" {
		t.Fatalf("want WARN tun.tcp, got %v %q", f.Level, f.Field)
	}
	// INFO slot describes; it must name the address actually probed and stay
	// free of imperatives (.claude/rules/ui-attention.md).
	if !strings.Contains(f.Message, "172.19.0.2") || !strings.Contains(f.Message, testTUNIface) {
		t.Fatalf("message must name the TUN and the probed peer: %q", f.Message)
	}
	if !strings.Contains(f.Message, "no answer") {
		t.Fatalf("timeout must read as silence, not as a refusal: %q", f.Message)
	}
	// CTA slot acts, and must not send the user at a restart that was already
	// measured not to fix this.
	if !strings.Contains(f.Suggestion, "127.0.0.1:18080") {
		t.Fatalf("suggestion must offer the bridge as the way out: %q", f.Suggestion)
	}
	if strings.Contains(strings.ToLower(f.Suggestion), "restart sing-box") {
		t.Fatalf("restart is a known non-fix for this symptom: %q", f.Suggestion)
	}
}

func TestCheckTUNTCPPlane_RefusedReadsDifferentlyFromSilence(t *testing.T) {
	res := tunprobe.Result{Peer: "172.19.0.2", UDPOK: true, Cause: tunprobe.CauseRefused}
	got := checkTUNTCPPlane(tunTCPConfig(), tunSystem(res, true, nil))
	if len(got) != 1 || !strings.Contains(got[0].Message, "connection refused") {
		t.Fatalf("refusal must be spelled out: %+v", got)
	}
}

func TestCheckTUNTCPPlane_HealthyPlaneIsSilent(t *testing.T) {
	res := tunprobe.Result{Peer: "172.19.0.2", UDPOK: true, TCPOK: true}
	if got := checkTUNTCPPlane(tunTCPConfig(), tunSystem(res, true, nil)); len(got) != 0 {
		t.Fatalf("healthy plane must produce no finding: %+v", got)
	}
}

// Both legs dead means the tunnel is down or the derived peer never existed.
// Other checks own that; raising tun.tcp here would be a false alarm on every
// machine whose TUN address was relocated.
func TestCheckTUNTCPPlane_BothLegsDeadIsSilent(t *testing.T) {
	res := tunprobe.Result{Peer: "172.19.0.2", Cause: tunprobe.CauseTimeout}
	if got := checkTUNTCPPlane(tunTCPConfig(), tunSystem(res, true, nil)); len(got) != 0 {
		t.Fatalf("both-dead must produce no finding: %+v", got)
	}
}

// No TUN, no probe: the check must not spend a dial (nor a timeout) on a
// machine running proxy-only.
func TestCheckTUNTCPPlane_DownAdapterSkipsTheProbe(t *testing.T) {
	calls := 0
	res := tunprobe.Result{Peer: "172.19.0.2", UDPOK: true, Cause: tunprobe.CauseTimeout}
	got := checkTUNTCPPlane(tunTCPConfig(), tunSystem(res, false, &calls))
	if len(got) != 0 || calls != 0 {
		t.Fatalf("want silence and no probe, got %d findings and %d calls", len(got), calls)
	}
}

func TestCheckTUNTCPPlane_UnwiredProbeIsSilent(t *testing.T) {
	sys := System{Adapters: tunAdapters(true)}
	if got := checkTUNTCPPlane(tunTCPConfig(), sys); len(got) != 0 {
		t.Fatalf("nil TUNPlane must produce no finding: %+v", got)
	}
}

func TestCheckTUNTCPPlane_NoInterfaceConfiguredIsSilent(t *testing.T) {
	cfg := tunTCPConfig()
	cfg.SingBox.TUNInterface = ""
	calls := 0
	res := tunprobe.Result{Peer: "172.19.0.2", UDPOK: true, Cause: tunprobe.CauseTimeout}
	if got := checkTUNTCPPlane(cfg, tunSystem(res, true, &calls)); len(got) != 0 || calls != 0 {
		t.Fatalf("want silence and no probe, got %d findings and %d calls", len(got), calls)
	}
}

func TestTunAdapterUp(t *testing.T) {
	ads := tunAdapters(true)()
	if !tunAdapterUp(ads, testTUNIface) {
		t.Fatal("configured interface should match by name")
	}
	if !tunAdapterUp(ads, "SingBox-Master-Tun") {
		t.Fatal("match must be case-insensitive")
	}
	if tunAdapterUp(ads, "karing-tun") {
		t.Fatal("another vendor's TUN must not satisfy the check")
	}
	if tunAdapterUp(tunAdapters(false)(), testTUNIface) {
		t.Fatal("a down adapter is not an active TUN")
	}
}

// --- B133 root-cause attribution -------------------------------------------

func deadPlane() tunprobe.Result {
	return tunprobe.Result{Peer: "172.19.0.2", UDPOK: true, Cause: tunprobe.CauseTimeout}
}

// tunSystemShield stubs the two registry facts: the TUN's firewall profile and
// every profile's inbound policy. catOK=false models "category unknown".
func tunSystemShield(cat winnet.NetworkCategory, catOK bool, profiles map[winnet.NetworkCategory]winnet.FirewallProfile) System {
	sys := tunSystem(deadPlane(), true, nil)
	sys.NetworkCategory = func(string) (winnet.NetworkCategory, bool) { return cat, catOK }
	sys.FirewallProfiles = func() map[winnet.NetworkCategory]winnet.FirewallProfile { return profiles }
	return sys
}

// Live specimen 2026-09-02: PublicProfile DoNotAllowExceptions=1, TUN network in
// Public, stack system. The finding must name the cause and hand over the fix,
// not the workaround.
func TestCheckTUNTCPPlane_ShieldedPublicProfileIsNamedAsCause(t *testing.T) {
	profiles := map[winnet.NetworkCategory]winnet.FirewallProfile{
		winnet.NetworkCategoryPublic:  {Enabled: true, BlockAllInbound: true},
		winnet.NetworkCategoryPrivate: {Enabled: true},
	}
	got := checkTUNTCPPlane(tunTCPConfig(), tunSystemShield(winnet.NetworkCategoryPublic, true, profiles))
	if len(got) != 1 || got[0].Field != "tun.tcp" || got[0].Level != LevelWarn {
		t.Fatalf("want one WARN tun.tcp finding, got %+v", got)
	}
	f := got[0]
	for _, want := range []string{"Public profile", "block ALL inbound", testTUNIface, "172.19.0.2", "no answer"} {
		if !strings.Contains(f.Message, want) {
			t.Errorf("message must contain %q: %q", want, f.Message)
		}
	}
	if !strings.Contains(f.Suggestion, `Set-NetConnectionProfile -InterfaceAlias "`+testTUNIface+`" -NetworkCategory Private`) {
		t.Errorf("Public-profile case must offer moving the TUN network to Private: %q", f.Suggestion)
	}
	if !strings.Contains(f.Suggestion, "tun_stack: mixed") {
		t.Errorf("suggestion must offer the stack that never crosses the firewall: %q", f.Suggestion)
	}
	if strings.Contains(f.Suggestion, "Set-NetFirewallProfile") {
		t.Errorf("weakening the Public shield is not the recommended fix: %q", f.Suggestion)
	}
}

// A shielded Private profile cannot be escaped by moving to Private; the CTA
// must target the profile setting instead.
func TestCheckTUNTCPPlane_ShieldedPrivateProfileSuggestsProfileFix(t *testing.T) {
	profiles := map[winnet.NetworkCategory]winnet.FirewallProfile{
		winnet.NetworkCategoryPrivate: {Enabled: true, BlockAllInbound: true},
	}
	got := checkTUNTCPPlane(tunTCPConfig(), tunSystemShield(winnet.NetworkCategoryPrivate, true, profiles))
	if len(got) != 1 {
		t.Fatalf("want one finding, got %+v", got)
	}
	if !strings.Contains(got[0].Message, "Private profile") {
		t.Errorf("message must name the Private profile: %q", got[0].Message)
	}
	if !strings.Contains(got[0].Suggestion, "Set-NetFirewallProfile -Profile Private -AllowInboundRules True") {
		t.Errorf("Private case must offer re-allowing inbound rules: %q", got[0].Suggestion)
	}
	if strings.Contains(got[0].Suggestion, "Set-NetConnectionProfile") {
		t.Errorf("moving to Private is a no-op when Private itself is shielded: %q", got[0].Suggestion)
	}
}

// The shield on a profile the TUN is NOT in explains nothing; the generic
// finding must stand untouched.
func TestCheckTUNTCPPlane_ShieldOnAnotherProfileIsNotBlamed(t *testing.T) {
	profiles := map[winnet.NetworkCategory]winnet.FirewallProfile{
		winnet.NetworkCategoryPublic:  {Enabled: true, BlockAllInbound: true},
		winnet.NetworkCategoryPrivate: {Enabled: true},
	}
	got := checkTUNTCPPlane(tunTCPConfig(), tunSystemShield(winnet.NetworkCategoryPrivate, true, profiles))
	assertGenericTUNFinding(t, got)
}

func TestCheckTUNTCPPlane_UnknownCategoryKeepsGenericFinding(t *testing.T) {
	profiles := map[winnet.NetworkCategory]winnet.FirewallProfile{
		winnet.NetworkCategoryPublic: {Enabled: true, BlockAllInbound: true},
	}
	got := checkTUNTCPPlane(tunTCPConfig(), tunSystemShield(winnet.NetworkCategoryPublic, false, profiles))
	assertGenericTUNFinding(t, got)
}

// A disabled firewall drops nothing, whatever its stored shield flag says.
func TestCheckTUNTCPPlane_DisabledFirewallIsNotBlamed(t *testing.T) {
	profiles := map[winnet.NetworkCategory]winnet.FirewallProfile{
		winnet.NetworkCategoryPublic: {Enabled: false, BlockAllInbound: true},
	}
	got := checkTUNTCPPlane(tunTCPConfig(), tunSystemShield(winnet.NetworkCategoryPublic, true, profiles))
	assertGenericTUNFinding(t, got)
}

// gvisor/mixed terminate TCP inside sing-box; no inbound connection ever
// reaches the firewall, so the shield cannot be the cause there.
func TestCheckTUNTCPPlane_NonSystemStackIsNotBlamedOnFirewall(t *testing.T) {
	profiles := map[winnet.NetworkCategory]winnet.FirewallProfile{
		winnet.NetworkCategoryPublic: {Enabled: true, BlockAllInbound: true},
	}
	for _, stack := range []string{config.TUNStackMixed, config.TUNStackGvisor} {
		cfg := tunTCPConfig()
		cfg.SingBox.TUNStack = stack
		got := checkTUNTCPPlane(cfg, tunSystemShield(winnet.NetworkCategoryPublic, true, profiles))
		assertGenericTUNFinding(t, got)
	}
}

// Manual mode: the stack lives in the user's JSON, unknown here — no attribution.
func TestCheckTUNTCPPlane_ManualModeIsNotAttributed(t *testing.T) {
	profiles := map[winnet.NetworkCategory]winnet.FirewallProfile{
		winnet.NetworkCategoryPublic: {Enabled: true, BlockAllInbound: true},
	}
	cfg := tunTCPConfig()
	cfg.SingBox.ConfigMode = config.SingBoxConfigModeManual
	got := checkTUNTCPPlane(cfg, tunSystemShield(winnet.NetworkCategoryPublic, true, profiles))
	assertGenericTUNFinding(t, got)
}

// Unwired seams (older callers, tests) keep the pre-attribution behaviour.
func TestCheckTUNTCPPlane_UnwiredFactsKeepGenericFinding(t *testing.T) {
	got := checkTUNTCPPlane(tunTCPConfig(), tunSystem(deadPlane(), true, nil))
	assertGenericTUNFinding(t, got)
}

func assertGenericTUNFinding(t *testing.T, got []Finding) {
	t.Helper()
	if len(got) != 1 {
		t.Fatalf("want one finding, got %+v", got)
	}
	f := got[0]
	if strings.Contains(f.Message, "profile is set to block") {
		t.Fatalf("firewall must not be blamed without proof: %q", f.Message)
	}
	if !strings.Contains(f.Suggestion, "127.0.0.1:18080") {
		t.Fatalf("generic finding keeps the bridge workaround: %q", f.Suggestion)
	}
}
