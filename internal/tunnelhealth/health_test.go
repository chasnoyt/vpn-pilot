package tunnelhealth

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/dnsprobe"
	"singbox-watchdog/internal/events"
)

// The DNS probe is a seam (Guard.probeFn), not a PowerShell command. newGuard
// renders each probe call into the psStub's call log as
//
//	dns-probe ip=<ip> if=<ifIndex>
//
// so a single stub still answers everything and every existing assertion about
// call counts keeps working.
//
// honestChannel wraps a responder so the canary (TEST-NET-1) stays silent — what
// an un-hijacked probe channel looks like.
//
// Worth stating plainly: a stub that answers "ok" to EVERY probe is simulating a
// hijacked channel, which is exactly the B112 bug. Several tests here used to do
// that without realising it, and read the resulting "reachable" as proof of
// health. Wrap the honest ones; leave the hijack tests unwrapped.
func honestChannel(respond func(string) (string, error)) func(string) (string, error) {
	return func(cmd string) (string, error) {
		if strings.Contains(cmd, dnsprobe.CanaryIP) {
			return "no", nil
		}
		return respond(cmd)
	}
}

type recLog struct {
	mu    sync.Mutex
	lines []string
}

func (r *recLog) fn(level, msg string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, level+":"+msg)
}

func (r *recLog) contains(s string) bool {
	return r.countContains(s) > 0
}

func (r *recLog) countContains(s string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, l := range r.lines {
		if strings.Contains(l, s) {
			n++
		}
	}
	return n
}

type psStub struct {
	mu      sync.Mutex
	calls   []string
	respond func(cmd string) (string, error)
}

func (s *psStub) fn(ctx context.Context, cmd string) (string, error) {
	s.mu.Lock()
	s.calls = append(s.calls, cmd)
	s.mu.Unlock()
	if s.respond != nil {
		return s.respond(cmd)
	}
	return "", errors.New("psStub: no responder")
}

func (s *psStub) countContains(sub string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if strings.Contains(c, sub) {
			n++
		}
	}
	return n
}

func newGuard(t *testing.T, respond func(string) (string, error)) (*Guard, *recLog, *psStub) {
	t.Helper()
	rl := &recLog{}
	stub := &psStub{respond: respond}
	g := New(rl.fn)
	g.runPSFn = stub.fn
	g.nativeReads = false // adapter/DNS reads go through the stub
	// Route the probe seam through the same stub, rendered as a command string.
	// Production binds probeFn to nativeProbe (a real pinned UDP socket).
	g.probeFn = func(ctx context.Context, ip string, ifIndex int) bool {
		out, err := stub.fn(ctx, fmt.Sprintf("dns-probe ip=%s if=%d", ip, ifIndex))
		return dnsprobe.Answered(out, err)
	}
	g.elevatedFn = func() (bool, error) { return true, nil }
	// The data-plane gw/tcp signals touch the real network stack in
	// production; here they make no claim unless a test installs its own.
	g.gwFn = func(context.Context, int) signal { return signal{} }
	g.tcpFn = func(context.Context, string, int) signal { return signal{} }
	// No-op sleep: tests must never block on the real settle/postStepWait
	// constants; they only verify call sequencing.
	g.sleepFn = func(ctx context.Context, _ time.Duration) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return nil
	}
	return g, rl, stub
}

// ---- TunnelsForConfig ----

func TestTunnelsForConfig(t *testing.T) {
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"karing":   {Type: config.TypeProxy, Adapter: ""},
			"ovclient": {Type: config.TypeTunnel, Adapter: "OpenVPN TAP-Windows6"},
			"ac-corp":  {Type: config.TypeTunnel, Adapter: "Cisco Adapter"},
			"empty":    {Type: config.TypeTunnel, Adapter: ""},
		},
	}
	got := TunnelsForConfig(cfg)
	if len(got) != 2 {
		t.Fatalf("expected 2 tunnels, got %d: %v", len(got), got)
	}
	have := map[string]string{}
	for _, c := range got {
		have[c.Name] = c.Adapter
	}
	if have["ovclient"] != "OpenVPN TAP-Windows6" || have["ac-corp"] != "Cisco Adapter" {
		t.Fatalf("missing expected clients: %v", got)
	}
}

func TestTunnelsForConfig_NilCfg(t *testing.T) {
	if got := TunnelsForConfig(nil); got != nil {
		t.Fatalf("nil cfg → expected nil, got %v", got)
	}
}

// ---- CheckAndRecover paths ----

func TestCheckAndRecover_NotElevated_Skips(t *testing.T) {
	g, rl, stub := newGuard(t, func(string) (string, error) {
		t.Fatalf("no PS calls expected when not elevated")
		return "", nil
	})
	g.elevatedFn = func() (bool, error) { return false, nil }
	g.CheckAndRecover(context.Background(), []TunnelClient{{Name: "x", Adapter: "y"}})
	if stub.countContains("") != 0 {
		t.Fatalf("no PS calls expected, got %d", stub.countContains(""))
	}
	if !rl.contains("NOT elevated") {
		t.Fatalf("expected NOT elevated log, got %v", rl.lines)
	}
}

func TestCheckAndRecover_AdapterNotUp_Skips(t *testing.T) {
	g, rl, stub := newGuard(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "Get-NetAdapter") {
			return "Disconnected|7", nil
		}
		t.Fatalf("no further PS calls expected when adapter not Up: %q", cmd)
		return "", nil
	})
	g.CheckAndRecover(context.Background(), []TunnelClient{{Name: "openvpn", Adapter: "TAP"}})
	if stub.countContains("Disable-NetAdapter") != 0 {
		t.Fatalf("must not Disable a non-Up adapter")
	}
	if !rl.contains("nothing to verify") {
		t.Fatalf("expected nothing-to-verify log, got %v", rl.lines)
	}
}

func TestCheckAndRecover_UpAndDNSReachable_NoOp(t *testing.T) {
	g, rl, stub := newGuard(t, honestChannel(func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter") && strings.Contains(cmd, "TAP"):
			return "Up|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.205.0.53", nil
		case strings.Contains(cmd, "dns-probe"):
			return "ok", nil
		}
		t.Fatalf("unexpected PS call: %q", cmd)
		return "", nil
	}))
	g.CheckAndRecover(context.Background(), []TunnelClient{{Name: "ovpn", Adapter: "TAP"}})
	if stub.countContains("Disable-NetAdapter") != 0 {
		t.Fatalf("healthy tunnel must not be recovered")
	}
	if !rl.contains("healthy") {
		t.Fatalf("expected healthy log, got %v", rl.lines)
	}
}

// The pin IS the fix (B112). A probe that is not sent through the adapter under
// test is handed to the routing table, which puts it into sing-box's TUN, where
// port 53 is hijacked and answered locally — and that is exactly how this guard
// went silently green for months. ifIndex must reach the socket.
func TestProbeIsPinnedToTheAdapterUnderTest(t *testing.T) {
	g, _, stub := newGuard(t, honestChannel(func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Up|42", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.205.0.53", nil
		case strings.Contains(cmd, "dns-probe"):
			return "ok", nil
		}
		t.Fatalf("unexpected PS call: %q", cmd)
		return "", nil
	}))
	g.CheckAndRecover(context.Background(), []TunnelClient{{Name: "ovpn", Adapter: "TAP"}})

	if n := stub.countContains("dns-probe ip=10.205.0.53 if=42"); n != 1 {
		t.Fatalf("the DNS probe must be pinned to the adapter's ifIndex (42), got %d such calls out of %v", n, stub.calls)
	}
	// The canary is pinned to the same adapter — a canary sent by some other path
	// would be answering a different question than the probe it validates.
	if n := stub.countContains("dns-probe ip=" + dnsprobe.CanaryIP + " if=42"); n != 1 {
		t.Fatalf("the canary must be pinned to the same adapter, got %d such calls out of %v", n, stub.calls)
	}
	if n := stub.countContains("if=0"); n != 0 {
		t.Fatalf("ifIndex 0 hands the packet back to the routing table — that is the bug, not the fix (%d calls)", n)
	}
}

func TestCheckAndRecover_UpAndDNSDead_EmitsAlertOnly(t *testing.T) {
	// Probe fails: package emits a Warn alert but NEVER touches the
	// adapter or any service. The 2026-05-27 reconnect-loop incident
	// (B16) was caused by auto-recovery acting on a false-positive
	// probe — recovery authority is now reserved to the user.
	g, rl, stub := newGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter") && strings.Contains(cmd, "TAP"):
			return "Up|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.205.0.53,10.205.0.52", nil
		case strings.Contains(cmd, "dns-probe"):
			return "no", nil
		}
		t.Fatalf("unexpected PS call (alert-only mode must not touch system): %q", cmd)
		return "", nil
	})
	g.CheckAndRecover(context.Background(), []TunnelClient{
		{Name: "ovpn", Adapter: "TAP", Kind: config.KindOpenVPN},
	})

	for _, forbidden := range []string{"Disable-NetAdapter", "Enable-NetAdapter", "Stop-Service", "Start-Service", "Stop-Process"} {
		if stub.countContains(forbidden) != 0 {
			t.Fatalf("alert-only mode forbids %s, but it ran %d times", forbidden, stub.countContains(forbidden))
		}
	}
	if !rl.contains("manual reconnect suggested") {
		t.Fatalf("expected zombie alert log, got %v", rl.lines)
	}
}

func TestCheckAndRecover_UpNoDNS_Skips(t *testing.T) {
	g, rl, stub := newGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Up|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "", nil
		}
		t.Fatalf("unexpected PS call: %q", cmd)
		return "", nil
	})
	g.CheckAndRecover(context.Background(), []TunnelClient{{Name: "ovpn", Adapter: "TAP"}})
	if stub.countContains("Disable-NetAdapter") != 0 {
		t.Fatalf("must not recover when no probe target")
	}
	if !rl.contains("no probe target") {
		t.Fatalf("expected no-probe-target log, got %v", rl.lines)
	}
}

// New semantics (2026-05-27 fix): dnsVerdict only probes PRIVATE
// IPv4 addresses (RFC 1918). Public DNS and IPv6 fec0:: are skipped.
// If the list has nothing probable at all, the verdict is Indeterminate
// (cannot prove zombie → do not recover).

func TestDNSVerdict_SkipsFec0AndPublic(t *testing.T) {
	g, _, stub := newGuard(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "dns-probe") {
			t.Fatalf("no probe expected for public+fec0-only list, got %q", cmd)
		}
		return "no", nil
	})
	// Mix of fec0 and public DNS — no private, nothing to probe.
	got := g.dnsVerdict(context.Background(), 7,
		[]string{"fec0:0:0:ffff::1", "8.8.8.8", "1.1.1.1"})
	if got != dnsprobe.Indeterminate {
		t.Fatalf("no private targets → Indeterminate, got %v", got)
	}
	if stub.countContains("dns-probe") != 0 {
		t.Fatalf("expected zero probe calls, got %d", stub.countContains("dns-probe"))
	}
}

func TestDNSVerdict_PrivateUnreachable_IsUnreachable(t *testing.T) {
	g, _, stub := newGuard(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "dns-probe") && strings.Contains(cmd, "10.205.0.53") {
			return "no", nil
		}
		if strings.Contains(cmd, "dns-probe") && strings.Contains(cmd, "10.0.0.1") {
			return "no", nil
		}
		t.Fatalf("unexpected call: %q", cmd)
		return "", nil
	})
	// Mix: private (probed and fail) + public (skipped).
	got := g.dnsVerdict(context.Background(), 7,
		[]string{"10.205.0.53", "8.8.8.8", "10.0.0.1"})
	if got != dnsprobe.Unreachable {
		t.Fatalf("all private targets silent → Unreachable (zombie), got %v", got)
	}
	// 2 private probes expected, public 8.8.8.8 skipped. And NO canary probe:
	// nothing answered, so there is no positive to validate.
	if c := stub.countContains("dns-probe"); c != 2 {
		t.Fatalf("expected 2 probes (private only, no canary), got %d", c)
	}
	if c := stub.countContains(dnsprobe.CanaryIP); c != 0 {
		t.Fatalf("a silent probe needs no canary validation, but the canary ran %d times", c)
	}
}

func TestDNSVerdict_PrivateReachable_IsReachable(t *testing.T) {
	g, _, stub := newGuard(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, dnsprobe.CanaryIP) {
			return "no", nil // an honest channel: TEST-NET-1 stays silent
		}
		if strings.Contains(cmd, "dns-probe") {
			return "ok", nil
		}
		return "", nil
	})
	got := g.dnsVerdict(context.Background(), 7, []string{"10.205.0.53"})
	if got != dnsprobe.Reachable {
		t.Fatalf("private DNS answered and the canary stayed silent → Reachable, got %v", got)
	}
	if c := stub.countContains(dnsprobe.CanaryIP); c != 1 {
		t.Fatalf("a positive must be validated against the canary exactly once, got %d probes", c)
	}
}

// B112: sing-box's TUN answers UDP:53 for every destination, so the probe says
// "reachable" even for an address that cannot host a DNS server. Verified on a
// live machine 2026-07-13: 192.168.99.99 and 172.16.99.99 both returned "ok".
//
// A guard that believes that is permanently, silently green. The verdict must be
// Indeterminate — "I cannot tell" — and nothing may act on it.
func TestDNSVerdict_HijackedChannel_IsIndeterminate(t *testing.T) {
	g, rl, _ := newGuard(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "dns-probe") {
			return "ok", nil // everything answers, including the canary
		}
		return "", nil
	})
	got := g.dnsVerdict(context.Background(), 7, []string{"10.205.0.53"})
	if got != dnsprobe.Indeterminate {
		t.Fatalf("the canary answered → the channel is lying → Indeterminate, got %v", got)
	}
	if !rl.contains("SUSPENDED") {
		t.Fatalf("a suspended detector must say so out loud, got %v", rl.lines)
	}
}

// The WARN is emitted on every healthy probe's canary check. Once per session is
// informative; once per tick would drown the log it exists to make legible.
func TestDNSVerdict_HijackWarnsOncePerSession(t *testing.T) {
	g, rl, _ := newGuard(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "dns-probe") {
			return "ok", nil
		}
		return "", nil
	})
	for i := 0; i < 5; i++ {
		g.dnsVerdict(context.Background(), 7, []string{"10.205.0.53"})
	}
	if n := rl.countContains("SUSPENDED"); n != 1 {
		t.Fatalf("want exactly 1 hijack WARN across 5 cycles, got %d", n)
	}
}

// The end-to-end shape of the bug: adapter Up, DNS configured, probe channel
// hijacked. The guard must neither report the tunnel healthy nor call it a
// zombie -- and must not touch the machine either way.
func TestCheckAndRecover_HijackedChannel_SuspendsDetection(t *testing.T) {
	g, rl, stub := newGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter") && strings.Contains(cmd, "TAP"):
			return "Up|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.205.0.53", nil
		case strings.Contains(cmd, "dns-probe"):
			return "ok", nil // hijacked: every destination answers
		}
		t.Fatalf("unexpected PS call: %q", cmd)
		return "", nil
	})
	g.CheckAndRecover(context.Background(), []TunnelClient{{Name: "ovpn", Adapter: "TAP"}})

	if rl.contains("healthy") {
		t.Fatalf("must not claim health on a verdict it cannot support, got %v", rl.lines)
	}
	if rl.contains("manual reconnect suggested") {
		t.Fatalf("must not cry zombie on a verdict it cannot support, got %v", rl.lines)
	}
	if !rl.contains("SUSPENDED") {
		t.Fatalf("expected the hijack WARN, got %v", rl.lines)
	}
	for _, forbidden := range []string{"Disable-NetAdapter", "Enable-NetAdapter", "Stop-Service", "Start-Service"} {
		if stub.countContains(forbidden) != 0 {
			t.Fatalf("an indeterminate verdict forbids %s, but it ran", forbidden)
		}
	}
}

func TestIsPrivateIPv4(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"10.0.0.1", true},
		{"10.255.255.255", true},
		{"172.16.0.1", true},
		{"172.31.255.255", true},
		{"172.32.0.1", false}, // outside 172.16-31
		{"172.15.0.1", false},
		{"10.205.0.53", true},
		{"192.168.0.0", true},
		{"169.254.1.1", true}, // link-local
		{"8.8.8.8", false},
		{"1.1.1.1", false},
		{"77.88.8.8", false},
		{"fec0:0:0:ffff::1", false},
		{"", false},
		{"not.an.ip", false},
	}
	for _, c := range cases {
		got := isPrivateIPv4(c.ip)
		if got != c.want {
			t.Errorf("isPrivateIPv4(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
}

// ---- Alert-only behaviour (post-B16) ----

// zombieStub answers every PS call to always look like a zombie tunnel
// (Up adapter + private DNS + UDP probe fails). In alert-only mode the
// stub does NOT need to handle Disable/Enable/Service calls — they
// must never happen.
func zombieStub(t *testing.T) func(string) (string, error) {
	t.Helper()
	return func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Up|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.205.0.53", nil
		case strings.Contains(cmd, "dns-probe"):
			return "no", nil
		}
		return "", errors.New("alert-only mode must not run: " + cmd)
	}
}

func TestProbe_ZombieEmitsAlertNoRecovery(t *testing.T) {
	g, rl, stub := newGuard(t, zombieStub(t))
	// Buffered bus — we read directly, no drainer goroutine, no race.
	bus := events.NewBus()

	g.probeOnce(context.Background(), bus,
		TunnelClient{Name: "ovpn", Adapter: "TAP", Kind: config.KindOpenVPN})

	// Zero recovery commands must run.
	for _, forbidden := range []string{"Disable-NetAdapter", "Enable-NetAdapter", "Stop-Service", "Start-Service", "Stop-Process"} {
		if stub.countContains(forbidden) != 0 {
			t.Fatalf("alert-only forbids %s, ran %d times", forbidden, stub.countContains(forbidden))
		}
	}
	if !rl.contains("manual reconnect suggested") {
		t.Fatalf("expected zombie alert log, got %v", rl.lines)
	}

	// Exactly one Warn-level RuntimeAlert must be in the bus channel
	// with a kind-specific suggestion.
	select {
	case e := <-bus.Events:
		if e.Kind != events.RuntimeAlert {
			t.Fatalf("expected RuntimeAlert, got %v", e.Kind)
		}
		if e.RuntimeAlert.Level != events.SevWarn {
			t.Fatalf("expected Warn level, got %d", e.RuntimeAlert.Level)
		}
		if !strings.Contains(strings.ToLower(e.RuntimeAlert.Suggestion), "openvpn") {
			t.Fatalf("expected OpenVPN-specific suggestion, got %q", e.RuntimeAlert.Suggestion)
		}
	default:
		t.Fatalf("no RuntimeAlert emitted")
	}
}

func TestProbe_RepeatedZombieRateLimits(t *testing.T) {
	g, _, _ := newGuard(t, zombieStub(t))
	bus := events.NewBus()
	emitCount := 0
	done := make(chan struct{})
	go func() {
		defer close(done)
		for e := range bus.Events {
			if e.Kind == events.RuntimeAlert && e.RuntimeAlert.Level == events.SevWarn {
				emitCount++
			}
		}
	}()

	// Pin clock so we control rate-limit deterministically.
	base := time.Now()
	g.nowFn = func() time.Time { return base }

	c := TunnelClient{Name: "ovpn", Adapter: "TAP", Kind: config.KindOpenVPN}

	// Three consecutive zombie probes within the rate-limit window
	// should emit ONE alert, not three.
	for i := 0; i < 3; i++ {
		g.probeOnce(context.Background(), bus, c)
	}
	time.Sleep(50 * time.Millisecond) // let drainer pick up

	if emitCount != 1 {
		t.Fatalf("expected 1 alert within rate-limit window, got %d", emitCount)
	}

	// Advance past the rate-limit window: next probe re-emits.
	g.nowFn = func() time.Time { return base.Add(alertRepeatInterval + time.Second) }
	g.probeOnce(context.Background(), bus, c)
	time.Sleep(50 * time.Millisecond)

	if emitCount != 2 {
		t.Fatalf("expected 2 alerts after window expired, got %d", emitCount)
	}
}

func TestProbe_HealthyAfterZombieClearsAlert(t *testing.T) {
	probeAnswer := "no"
	respond := honestChannel(func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Up|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.205.0.53", nil
		case strings.Contains(cmd, "dns-probe"):
			return probeAnswer, nil
		}
		return "", errors.New("alert-only mode must not run: " + cmd)
	})
	g, rl, _ := newGuard(t, respond)
	bus := events.NewBus()
	alerts := make(chan events.Event, 8)
	go func() {
		for e := range bus.Events {
			alerts <- e
		}
	}()

	c := TunnelClient{Name: "ovpn", Adapter: "TAP", Kind: config.KindOpenVPN}

	// 1st probe: zombie → Warn alert.
	g.probeOnce(context.Background(), bus, c)
	// 2nd probe: tunnel recovered (externally, e.g. user reconnect) → Info clear alert.
	probeAnswer = "ok"
	g.probeOnce(context.Background(), bus, c)
	time.Sleep(50 * time.Millisecond)

	if !rl.contains("healthy") {
		t.Fatalf("expected healthy log after recovery, got %v", rl.lines)
	}

	// Last alert in the channel must be Info (the clear).
	var lastLevel events.Severity = -1
	drain := true
	for drain {
		select {
		case e := <-alerts:
			lastLevel = e.RuntimeAlert.Level
		default:
			drain = false
		}
	}
	if lastLevel != events.SevInfo {
		t.Fatalf("expected last alert to be Info (clear), got level %d", lastLevel)
	}
}

func TestEmitZombieAlertCarriesActionableSuggestion(t *testing.T) {
	g, _, _ := newGuard(t, func(string) (string, error) { return "", nil })
	bus := events.NewBus()

	g.emitZombieAlert(bus, TunnelClient{Name: "ovpn", Adapter: "TAP", Kind: config.KindOpenVPN})

	select {
	case e := <-bus.Events:
		if e.Kind != events.RuntimeAlert {
			t.Fatalf("expected RuntimeAlert, got %v", e.Kind)
		}
		if e.RuntimeAlert.Level != events.SevWarn {
			t.Fatalf("expected Warn level, got %d", e.RuntimeAlert.Level)
		}
		if !strings.Contains(e.RuntimeAlert.Field, "tunnel-health:ovpn") {
			t.Fatalf("expected Field tunnel-health:ovpn, got %q", e.RuntimeAlert.Field)
		}
		if !strings.Contains(strings.ToLower(e.RuntimeAlert.Suggestion), "openvpn") {
			t.Fatalf("expected OpenVPN-specific suggestion, got %q", e.RuntimeAlert.Suggestion)
		}
	default:
		t.Fatalf("no event emitted")
	}
}

func TestClearAlertSendsInfoLevelForUpsertClear(t *testing.T) {
	g, _, _ := newGuard(t, func(string) (string, error) { return "", nil })
	bus := events.NewBus()

	g.clearAlert(bus, TunnelClient{Name: "ovpn"})

	select {
	case e := <-bus.Events:
		if e.RuntimeAlert.Level != events.SevInfo {
			t.Fatalf("expected Info level for clear, got %d", e.RuntimeAlert.Level)
		}
		if e.RuntimeAlert.Field != "tunnel-health:ovpn" {
			t.Fatalf("expected Field tunnel-health:ovpn, got %q", e.RuntimeAlert.Field)
		}
	default:
		t.Fatalf("no event emitted")
	}
}
