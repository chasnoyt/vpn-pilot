package tunnelhealth

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/process"
	"singbox-watchdog/internal/winnet"
)

var (
	sOK   = signal{sigOK, "ok"}
	sFail = signal{sigFail, "silent"}
	sNA   = signal{}
)

func TestClassify(t *testing.T) {
	cases := []struct {
		name         string
		dns, gw, tcp signal
		want         string
	}{
		{"dns answers", sOK, sFail, sFail, events.TunnelDataOK},
		{"tcp answers", sFail, sFail, sOK, events.TunnelDataOK},
		// The 2026-11-02 state: gateway silent AND DNS silent.
		{"gw and dns silent", sFail, sFail, sNA, events.TunnelDataDead},
		{"dns and tcp silent, gw answers", sFail, sOK, sFail, events.TunnelDataDead},
		// The OpenVPN false-zombie (2026-09-29): pinned DNS silent while the
		// tunnel works. One witness is not a diagnosis.
		{"dns silent only", sFail, sOK, sNA, events.TunnelDataSuspect},
		{"gw silent only", sNA, sFail, sNA, events.TunnelDataSuspect},
		{"gw answers, nothing else to ask", sNA, sOK, sNA, events.TunnelDataOK},
		{"nothing to ask", sNA, sNA, sNA, events.TunnelDataUnknown},
	}
	for _, tc := range cases {
		if got := classify(tc.dns, tc.gw, tc.tcp); got != tc.want {
			t.Errorf("%s: classify = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestProbe_GatewaySilenceDoesNotBlameDNS(t *testing.T) {
	g, _, _ := newGuard(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "Get-NetAdapter") {
			return "Up|7", nil
		}
		if strings.Contains(cmd, "Get-DnsClientServerAddress") {
			return "", nil
		}
		return "", errors.New("unexpected command")
	})
	g.gwFn = func(context.Context, int) signal { return signal{sigFail, "gw 192.0.2.1 no ARP reply"} }
	bus := events.NewBus()
	r := g.probeOnce(t.Context(), bus, TunnelClient{Name: "client", Adapter: "adapter"})
	if r.verdict != events.TunnelDataSuspect || r.dns.state != sigNA {
		t.Fatalf("unexpected probe result: %+v", r)
	}
	select {
	case e := <-bus.Events:
		msg := e.RuntimeAlert.Message
		if strings.Contains(msg, "DNS") || !strings.Contains(msg, "192.0.2.1") {
			t.Errorf("gateway-only failure reported as %q", msg)
		}
	default:
		t.Fatal("missing alert")
	}
}

func TestGatewaySignal(t *testing.T) {
	gw := netip.MustParseAddr("198.51.100.1")
	if s := gatewaySignal(gw, winnet.Neighbor{MAC: "00-11-22-33-44-55", State: winnet.NeighborReachable}, nil); s.state != sigOK {
		t.Errorf("resolved gateway = %v, want ok", s)
	}
	if s := gatewaySignal(gw, winnet.Neighbor{State: winnet.NeighborIncomplete}, syscall.Errno(67)); s.state != sigFail {
		t.Errorf("ERROR_BAD_NET_NAME = %v, want fail (the neighbor did not answer)", s)
	}
	// An API error that says nothing about the neighbor is no claim.
	if s := gatewaySignal(gw, winnet.Neighbor{}, syscall.Errno(87)); s.state != sigNA {
		t.Errorf("ERROR_INVALID_PARAMETER = %v, want no claim", s)
	}
}

type timeoutErr struct{}

func (timeoutErr) Error() string   { return "i/o timeout" }
func (timeoutErr) Timeout() bool   { return true }
func (timeoutErr) Temporary() bool { return true }

func TestTCPSignal(t *testing.T) {
	if s := tcpSignal("192.0.2.10:443", true, nil); s.state != sigOK {
		t.Errorf("answered = %v, want ok", s)
	}
	if s := tcpSignal("192.0.2.10:443", false, timeoutErr{}); s.state != sigFail {
		t.Errorf("timeout = %v, want fail", s)
	}
	// No route through this adapter: the destination is not this tunnel's.
	if s := tcpSignal("192.0.2.10:443", false, syscall.Errno(10051)); s.state != sigNA {
		t.Errorf("WSAENETUNREACH = %v, want no claim", s)
	}
}

func TestTunnelsForConfig_SharedAdapterActsThroughTheCLIClient(t *testing.T) {
	cfg := &config.Config{Clients: map[string]config.ClientSpec{
		"gui":  {Type: config.TypeTunnel, Adapter: "Ethernet 9", RunBy: config.RunByUser, Kind: "cisco"},
		"corp": {Type: config.TypeTunnel, Adapter: "Ethernet 9", RunBy: config.RunByCLI, Kind: "cisco"},
		"ovpn": {Type: config.TypeTunnel, Adapter: "TAP", RunBy: config.RunByUser, Kind: "openvpn"},
	}}
	got := TunnelsForConfig(cfg)
	if len(got) != 2 {
		t.Fatalf("want one entry per adapter, got %+v", got)
	}
	for _, c := range got {
		switch c.Adapter {
		case "Ethernet 9":
			if c.Name != "corp" || !c.CanReconnect || len(c.Aliases) != 1 || c.Aliases[0] != "gui" {
				t.Errorf("shared adapter entry = %+v, want actor corp (cli) with alias gui", c)
			}
		case "TAP":
			if c.CanReconnect {
				t.Errorf("a run_by=user session is the user's: %+v", c)
			}
		}
	}
}

func TestNoteEgressFailure_TriggersTheAdapterAndKeepsAnAddressTarget(t *testing.T) {
	g, _, _ := newGuard(t, nil)
	trig := g.register([]TunnelClient{{Name: "corp", Adapter: "Ethernet 9", Aliases: []string{"gui"}}})["Ethernet 9"]

	g.NoteEgressFailure("gui", "10.9.9.9:5432", "refused")
	select {
	case <-trig:
		t.Fatal("a refusal proves the host answered — not a trigger")
	default:
	}
	g.NoteEgressFailure("gui", "mail.corp.example", "timeout")
	select {
	case <-trig:
	default:
		t.Fatal("a timeout through an alias of the adapter must trigger a probe")
	}
	if _, ok := g.target("Ethernet 9"); ok {
		t.Fatal("a name is not a tcp target (resolving it would ask sing-box)")
	}
	g.NoteEgressFailure("corp", "10.9.9.9:5432", "timeout")
	if hp, ok := g.target("Ethernet 9"); !ok || hp != "10.9.9.9:5432" {
		t.Fatalf("target = %q ok=%v, want the failed address", hp, ok)
	}
	g.NoteEgressFailure("someone-else", "10.9.9.9:5432", "timeout") // not a tunnel client: ignored, no panic
}

// The deadly 2026-11-02 shape end to end: link Up, DNS silent, gateway silent.
// One probe is not enough; the confirming probe asks for exactly one reconnect.
func TestWatcher_ConfirmedDeadDataPlaneReconnectsOnce(t *testing.T) {
	restore := shortTimers()
	defer restore()

	g, rl, _ := newGuard(t, deadTunnelStub(t))
	g.gwFn = func(context.Context, int) signal { return signal{sigFail, "gw 198.51.100.1 no ARP reply (incomplete)"} }
	var mu sync.Mutex
	var asked []string
	g.SetRecovery(recoverReconnect, func(client, reason string) {
		mu.Lock()
		asked = append(asked, client+"|"+reason)
		mu.Unlock()
	})
	var published []events.TunnelDataStat
	g.SetDataSink(func(s events.TunnelDataStat) {
		mu.Lock()
		published = append(published, s)
		mu.Unlock()
	})

	link := make(chan process.LinkState, 4)
	watchAdapterUpFn = func(ctx context.Context, _ string, _ time.Duration) <-chan process.LinkState { return link }
	c := TunnelClient{Name: "corp", Adapter: "Ethernet 9", Kind: "cisco", CanReconnect: true, Aliases: []string{"gui"}}
	trig := g.register([]TunnelClient{c})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(1)
	go g.watchOne(ctx, events.NewBus(), c, trig[c.Adapter], &wg)
	link <- process.LinkDown // initial state
	link <- process.LinkUp   // a session comes up

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(asked)
		mu.Unlock()
		if n > 0 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // room for a wrong second request
	cancel()
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 {
		t.Fatalf("reconnect requests = %v, want exactly one after the confirming probe", asked)
	}
	if !strings.HasPrefix(asked[0], "corp|") || !strings.Contains(asked[0], "no ARP reply") {
		t.Fatalf("request = %q, want the actor client and the signals in the reason", asked[0])
	}
	if !rl.contains("looks dead") || !rl.contains("reconnecting (automatic 1/3") {
		t.Fatalf("log must show the confirmation and the attempt, got %v", rl.lines)
	}
	sawAlias := false
	for _, s := range published {
		if s.Client == "gui" && s.Verdict == events.TunnelDataDead {
			sawAlias = true
		}
	}
	if !sawAlias {
		t.Fatalf("the alias card must get the verdict too: %+v", published)
	}
}

// A probe that sees the data plane dead once, then healthy, never acts.
func TestWatcher_SingleDeadProbeDoesNotAct(t *testing.T) {
	restore := shortTimers()
	defer restore()
	g, _, stub := newGuard(t, nil)
	answer := "no"
	var mu sync.Mutex
	stub.respond = honestChannel(func(cmd string) (string, error) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case strings.Contains(cmd, "Get-NetAdapter"):
			return "Up|7", nil
		case strings.Contains(cmd, "Get-DnsClientServerAddress"):
			return "10.205.0.53", nil
		case strings.Contains(cmd, "dns-probe"):
			a := answer
			answer = "ok" // recovers on its own before the confirmation
			return a, nil
		}
		return "", errors.New("unexpected " + cmd)
	})
	g.gwFn = func(context.Context, int) signal { return signal{sigFail, "gw silent"} }
	called := 0
	g.SetRecovery(recoverReconnect, func(string, string) { called++ })

	link := make(chan process.LinkState, 4)
	watchAdapterUpFn = func(ctx context.Context, _ string, _ time.Duration) <-chan process.LinkState { return link }
	c := TunnelClient{Name: "corp", Adapter: "Ethernet 9", CanReconnect: true}
	trig := g.register([]TunnelClient{c})
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(1)
	go g.watchOne(ctx, events.NewBus(), c, trig[c.Adapter], &wg)
	link <- process.LinkDown
	link <- process.LinkUp
	time.Sleep(200 * time.Millisecond)
	cancel()
	wg.Wait()
	if called != 0 {
		t.Fatalf("a dead verdict that did not hold must not reconnect (called %d)", called)
	}
}

// The budget: one attempt per cooldown, three per hour, and a LinkDown (the
// reconnect's own side effect) refills nothing.
func TestTryRecover_Budget(t *testing.T) {
	g, rl, _ := newGuard(t, nil)
	now := time.Date(2026, 11, 2, 21, 0, 0, 0, time.UTC)
	g.nowFn = func() time.Time { return now }
	calls := 0
	g.SetRecovery(recoverReconnect, func(string, string) { calls++ })
	c := TunnelClient{Name: "corp", Adapter: "Ethernet 9", CanReconnect: true}
	dead := dataResult{verdict: events.TunnelDataDead, gw: sFail, dns: sFail, linkUp: true}
	bus := events.NewBus()

	if !g.tryRecover(bus, c, dead) {
		t.Fatal("first confirmed dead verdict must reconnect")
	}
	g.resetAlertState(c.Name) // what the reconnect's LinkDown does
	now = now.Add(time.Minute)
	if g.tryRecover(bus, c, dead) {
		t.Fatal("inside the cooldown: no second reconnect")
	}
	now = now.Add(recoverCooldown)
	if !g.tryRecover(bus, c, dead) {
		t.Fatal("after the cooldown: second attempt allowed")
	}
	now = now.Add(recoverCooldown)
	if !g.tryRecover(bus, c, dead) {
		t.Fatal("third attempt within the hour allowed")
	}
	now = now.Add(recoverCooldown)
	if g.tryRecover(bus, c, dead) {
		t.Fatal("fourth attempt within an hour must be refused")
	}
	if calls != 3 {
		t.Fatalf("reconnect requests = %d, want 3", calls)
	}
	if !rl.contains("pausing automatic reconnects") {
		t.Fatalf("an exhausted budget must say so, got %v", rl.lines)
	}
	select {
	case e := <-bus.Events:
		if e.RuntimeAlert.Level != events.SevError {
			t.Fatalf("exhausted budget alert level = %d, want Error", e.RuntimeAlert.Level)
		}
	default:
		t.Fatal("no alert for the exhausted budget")
	}
}

func TestTryRecover_NeverForUserSessionsOrAlertMode(t *testing.T) {
	g, _, _ := newGuard(t, nil)
	calls := 0
	dead := dataResult{verdict: events.TunnelDataDead, gw: sFail, dns: sFail, linkUp: true}
	g.SetRecovery(recoverReconnect, func(string, string) { calls++ })
	if g.tryRecover(nil, TunnelClient{Name: "gui", CanReconnect: false}, dead) {
		t.Fatal("run_by=user: the session is the user's")
	}
	g.SetRecovery(recoverAlert, func(string, string) { calls++ })
	if g.tryRecover(nil, TunnelClient{Name: "corp", CanReconnect: true}, dead) {
		t.Fatal("tunnel_recovery: alert must never act")
	}
	if calls != 0 {
		t.Fatalf("calls = %d", calls)
	}
}

func deadTunnelStub(t *testing.T) func(string) (string, error) {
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
		return "", errors.New("unexpected " + cmd)
	}
}

func shortTimers() func() {
	grace, confirm, debounce, watch := linkUpGrace, confirmDelay, triggerDebounce, watchAdapterUpFn
	linkUpGrace, confirmDelay, triggerDebounce = 5*time.Millisecond, 10*time.Millisecond, time.Millisecond
	return func() {
		linkUpGrace, confirmDelay, triggerDebounce, watchAdapterUpFn = grace, confirm, debounce, watch
	}
}
