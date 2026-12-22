package orchestrator

import (
	"testing"

	"singbox-watchdog/internal/activator"
	"singbox-watchdog/internal/config"
)

func setMockState(m *mockActivator, s activator.State) {
	m.mu.Lock()
	m.state = s
	m.mu.Unlock()
}

// RoutingReady follows the sing-box activator startSingBox stored: false
// before any start, true while it is Up, false again once it stops.
func TestRoutingReady_FollowsCurrentSingBox(t *testing.T) {
	o := &Orchestrator{}
	if o.RoutingReady() {
		t.Fatal("ready before sing-box was ever started")
	}
	var _ activator.RoutingGate = o

	sb := newMockActivator("sing-box", nil, nil)
	o.singboxCur.Store(&singBoxHolder{a: sb})
	if o.RoutingReady() {
		t.Fatal("ready while sing-box is still starting")
	}
	setMockState(sb, activator.StateUp)
	if !o.RoutingReady() {
		t.Fatal("not ready while sing-box is Up")
	}
	setMockState(sb, activator.StateDown)
	if o.RoutingReady() {
		t.Fatal("still ready after sing-box went down")
	}
}

// In auto mode an Up activator is not enough: the TUN must be up too (the
// activator reports Up before the process has even started).
func TestRoutingReady_AutoModeWaitsForTheTUN(t *testing.T) {
	cfg := &config.Config{SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto, TUNInterface: "pilot-tun"}}
	o := &Orchestrator{cfgPtr: newConfigSnapshot(cfg)}
	sb := newMockActivator("sing-box", nil, nil)
	setMockState(sb, activator.StateUp)
	o.singboxCur.Store(&singBoxHolder{a: sb})

	tunUp := false
	var asked string
	orig := tunUpFn
	tunUpFn = func(name string) bool { asked = name; return tunUp }
	t.Cleanup(func() { tunUpFn = orig })

	if o.RoutingReady() {
		t.Fatal("ready while the TUN is not up")
	}
	if asked != "pilot-tun" {
		t.Fatalf("probed %q, want the configured TUN", asked)
	}
	tunUp = true
	if !o.RoutingReady() {
		t.Fatal("not ready with sing-box Up and its TUN up")
	}

	// Manual mode: the interface name is the user's JSON — the activator decides.
	manual := &config.Config{SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeManual}}
	o.cfgPtr = newConfigSnapshot(manual)
	tunUp = false
	if !o.RoutingReady() {
		t.Fatal("manual mode must not wait for a TUN it cannot name")
	}
}
