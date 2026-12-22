package nrptguard

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/regwatch"
)

// gatedRule is the shared fixture: the pilot's own TUN DNS stays, the two
// corp resolvers behind the OpenVPN client are gated on it.
func gatedRule() config.NRPTRule {
	return config.NRPTRule{
		Namespace:         ".corp.example",
		NameServers:       []string{"172.19.0.2", "192.0.2.52", "192.0.2.53"},
		Client:            "ovpn",
		ClientNameServers: []string{"192.0.2.52", "192.0.2.53"},
	}
}

func TestRulesForConfig_CarriesTheClientGate(t *testing.T) {
	cfg := &config.Config{NRPT: config.NRPT{Rules: []config.NRPTRule{{
		Namespace:         " .corp.example ",
		NameServers:       []string{"172.19.0.2", " 192.0.2.52 "},
		Client:            " ovpn ",
		ClientNameServers: []string{" 192.0.2.52 "},
	}}}}
	got := RulesForConfig(cfg)
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	if got[0].Client != "ovpn" || len(got[0].ClientNameServers) != 1 || got[0].ClientNameServers[0] != "192.0.2.52" {
		t.Errorf("gate not carried/normalized: %+v", got[0])
	}
}

// While the client is confirmed down the gated servers leave the desired
// rule; a rule without a gate, or with its client up, is untouched.
func TestEffectiveRules_GatedServersLeaveWhileClientDown(t *testing.T) {
	g := New(nil)
	plain := config.NRPTRule{Namespace: ".other.example", NameServers: []string{"10.0.0.1", "10.0.0.2"}}
	rules := []config.NRPTRule{gatedRule(), plain}

	eff := g.effectiveRules(rules)
	if !sameServers(eff[0].NameServers, gatedRule().NameServers) {
		t.Errorf("client up: servers = %v, want the full list", eff[0].NameServers)
	}

	g.SetClientDown("ovpn", true)
	eff = g.effectiveRules(rules)
	if !sameServers(eff[0].NameServers, []string{"172.19.0.2"}) {
		t.Errorf("client down: servers = %v, want [172.19.0.2]", eff[0].NameServers)
	}
	if !sameServers(eff[1].NameServers, plain.NameServers) {
		t.Errorf("ungated rule must be untouched, got %v", eff[1].NameServers)
	}
	// The desired list handed in is not mutated.
	if len(rules[0].NameServers) != 3 {
		t.Errorf("effectiveRules mutated the input: %v", rules[0].NameServers)
	}

	g.SetClientDown("ovpn", false)
	eff = g.effectiveRules(rules)
	if !sameServers(eff[0].NameServers, gatedRule().NameServers) {
		t.Errorf("client back up: servers = %v, want the full list", eff[0].NameServers)
	}
}

// An existing rule for a declared namespace whose server list drifted
// (here: the client went down, so the corp resolvers must leave) is
// rewritten in place with Set-DnsClientNrptRule on its Name — never
// removed, never duplicated by a second Add.
func TestAcquire_DriftedServersAreSetNotReAdded(t *testing.T) {
	g, rl, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			return "{R1}|.corp.example|172.19.0.2,192.0.2.52,192.0.2.53\n", nil
		case strings.Contains(cmd, "Set-DnsClientNrptRule"):
			return "", nil
		}
		return "", errors.New("unexpected command: " + cmd)
	})
	g.SetClientDown("ovpn", true)
	g.Acquire(context.Background(), []config.NRPTRule{gatedRule()})

	if got := stub.callCount("Add-DnsClientNrptRule"); got != 0 {
		t.Errorf("add calls = %d, want 0 (namespace exists, must be updated)", got)
	}
	sets := 0
	for _, c := range stub.callsSnapshot() {
		if !strings.Contains(c, "Set-DnsClientNrptRule") {
			continue
		}
		sets++
		if !strings.Contains(c, "-Name '{R1}'") {
			t.Errorf("Set must address the existing rule by Name: %s", c)
		}
		if !strings.Contains(c, "-NameServers '172.19.0.2'") || strings.Contains(c, "192.0.2.52") {
			t.Errorf("Set must carry only the ungated servers: %s", c)
		}
	}
	if sets != 1 {
		t.Errorf("set calls = %d, want 1", sets)
	}
	var logged bool
	for _, l := range rl.snapshot() {
		if strings.Contains(l, "updated NRPT rule") && strings.Contains(l, ".corp.example") {
			logged = true
		}
	}
	if !logged {
		t.Errorf("an update must leave a log line; got %v", rl.snapshot())
	}
}

// A reordered list is drift too (the order is the resolver's fallback
// order), and a rule listed without a Name cannot be updated — warn, do
// not Add a duplicate.
func TestAcquire_ReorderIsDriftAndNamelessRuleOnlyWarns(t *testing.T) {
	want := []config.NRPTRule{{Namespace: ".corp.example", NameServers: []string{"192.0.2.52", "192.0.2.53"}}}
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			return "{R1}|.corp.example|192.0.2.53,192.0.2.52\n", nil
		case strings.Contains(cmd, "Set-DnsClientNrptRule"):
			return "", nil
		}
		return "", errors.New("unexpected command: " + cmd)
	})
	g.Acquire(context.Background(), want)
	if got := stub.callCount("Set-DnsClientNrptRule"); got != 1 {
		t.Errorf("reordered list: set calls = %d, want 1", got)
	}

	g2, rl2, stub2 := newTestGuard(t, func(cmd string) (string, error) {
		if strings.Contains(cmd, "Get-DnsClientNrptRule") {
			return ".corp.example|192.0.2.53,192.0.2.52\n", nil // legacy two-field row: no Name
		}
		return "", errors.New("unexpected command: " + cmd)
	})
	g2.Acquire(context.Background(), want)
	if got := stub2.callCount("Set-DnsClientNrptRule") + stub2.callCount("Add-DnsClientNrptRule"); got != 0 {
		t.Errorf("nameless drifted rule: writes = %d, want 0 (warn only)", got)
	}
	var warned bool
	for _, l := range rl2.snapshot() {
		if strings.HasPrefix(l, LevelWarn) && strings.Contains(l, "no Name") {
			warned = true
		}
	}
	if !warned {
		t.Errorf("expected a WARN about the nameless rule; got %v", rl2.snapshot())
	}
}

// A verdict change must not wait for the 30 s safety tick: SetClientDown
// kicks the watch loop, which reconciles right away.
func TestSetClientDown_KicksTheWatchLoop(t *testing.T) {
	src := &stubRegwatchSource{events: make(chan struct{})}
	g, _, stub := newTestGuard(t, func(cmd string) (string, error) {
		switch {
		case strings.Contains(cmd, "Get-DnsClientNrptRule"):
			return "{R1}|.corp.example|172.19.0.2,192.0.2.52,192.0.2.53\n", nil
		case strings.Contains(cmd, "Set-DnsClientNrptRule"):
			return "", nil
		}
		return "", errors.New("unexpected command: " + cmd)
	})
	g.regwatchSrc = src
	g.safetyInterval = time.Hour
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() { defer close(done); g.WatchRuntime(ctx, []config.NRPTRule{gatedRule()}) }()

	g.SetClientDown("ovpn", true)
	deadline := time.Now().Add(3 * time.Second)
	for stub.callCount("Set-DnsClientNrptRule") == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if got := stub.callCount("Set-DnsClientNrptRule"); got != 1 {
		t.Fatalf("set calls after the kick = %d, want 1", got)
	}
	// The same verdict again is not a transition: no second kick, no write.
	g.SetClientDown("ovpn", true)
	time.Sleep(50 * time.Millisecond)
	if got := stub.callCount("Set-DnsClientNrptRule"); got != 1 {
		t.Errorf("a repeated identical verdict re-reconciled (set calls = %d)", got)
	}
	cancel()
	<-done
	_ = regwatch.FellBack(false)
}
