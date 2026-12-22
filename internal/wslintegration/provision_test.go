package wslintegration

import (
	"strings"
	"testing"
)

func testPlan(t *testing.T) Plan {
	t.Helper()
	p, ok := NewPlan("172.24.160.1", 20, 18080, "Ubuntu")
	if !ok {
		t.Fatal("NewPlan should succeed for a valid IPv4 gateway")
	}
	return p
}

func TestSubnetFromGateway(t *testing.T) {
	cases := []struct {
		gw     string
		prefix int
		want   string
		ok     bool
	}{
		{"172.24.160.1", 20, "172.24.160.0/20", true},
		{"172.24.171.135", 20, "172.24.160.0/20", true}, // a distro IP resolves to the same /20
		{"192.168.240.1", 24, "192.168.240.0/24", true},
		{"10.0.0.5", 8, "10.0.0.0/8", true},
		{"not-an-ip", 20, "", false},
		{"::1", 20, "", false}, // IPv6 rejected (WSL2 NAT is v4)
		{"172.24.160.1", 40, "", false},
		{"172.24.160.1", -1, "", false},
	}
	for _, c := range cases {
		got, ok := SubnetFromGateway(c.gw, c.prefix)
		if ok != c.ok || got != c.want {
			t.Errorf("SubnetFromGateway(%q,%d) = (%q,%v); want (%q,%v)", c.gw, c.prefix, got, ok, c.want, c.ok)
		}
	}
}

func TestFirewallAllowCommand_ScopedToWSLSubnetOnly(t *testing.T) {
	cmd := testPlan(t).FirewallAllowCommand()
	for _, want := range []string{
		"New-NetFirewallRule",
		"-Direction Inbound",
		"-Action Allow",
		"-Protocol TCP",
		"-LocalPort 18080",
		"-LocalAddress 172.24.160.1", // WSL gateway IP only, NOT 0.0.0.0/LAN
		"-RemoteAddress 172.24.160.0/20",
	} {
		if !strings.Contains(cmd, want) {
			t.Errorf("firewall allow cmd missing %q:\n%s", want, cmd)
		}
	}
	// Guard against LAN exposure creeping in.
	if strings.Contains(cmd, "0.0.0.0") || strings.Contains(cmd, "-RemoteAddress Any") {
		t.Errorf("firewall rule must not be LAN-wide:\n%s", cmd)
	}
}

func TestFirewallRemoveMatchesAllowRuleName(t *testing.T) {
	p := testPlan(t)
	name := p.RuleName()
	if !strings.Contains(p.FirewallAllowCommand(), name) || !strings.Contains(p.FirewallRemoveCommand(), name) {
		t.Errorf("allow and remove must reference the same rule name %q", name)
	}
	if !strings.Contains(p.FirewallRemoveCommand(), "Remove-NetFirewallRule") {
		t.Error("remove command should call Remove-NetFirewallRule")
	}
	// Port-qualified name so a port change / second bridge cannot collide.
	if !strings.Contains(name, "18080") {
		t.Errorf("rule name should be port-qualified, got %q", name)
	}
}

func TestProxyScript_DynamicGatewayAndMarker(t *testing.T) {
	s := testPlan(t).ProxyScript()
	for _, want := range []string{
		proxyScriptMarker,
		`ip route show default | awk '{print $3}'`, // dynamic gateway — survives IP churn
		":18080",
		`export http_proxy=`,
		`export https_proxy="$http_proxy"`,
		"no_proxy=",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("proxy script missing %q:\n%s", want, s)
		}
	}
	// The gateway must NOT be hardcoded — it is resolved at shell start.
	if strings.Contains(s, "172.24.160.1") {
		t.Errorf("proxy script must resolve the gateway dynamically, not bake it in:\n%s", s)
	}
}

func TestVerifyCommand(t *testing.T) {
	v := testPlan(t).VerifyCommand()
	for _, want := range []string{`curl -x "http://172.24.160.1:18080"`, "https://github.com", "%{http_code}"} {
		if !strings.Contains(v, want) {
			t.Errorf("verify command missing %q:\n%s", want, v)
		}
	}
}

func TestChecklist_FourOrderedSteps(t *testing.T) {
	steps := testPlan(t).Checklist()
	if len(steps) != 4 {
		t.Fatalf("want 4 checklist steps, got %d: %v", len(steps), steps)
	}
	if !strings.Contains(steps[0], "firewall") || !strings.Contains(steps[1], ProxyScriptPath) ||
		!strings.Contains(steps[2], "allow_from") || !strings.Contains(steps[3], "verify") {
		t.Errorf("checklist steps out of expected order/content: %v", steps)
	}
}

// B120.b: opening the firewall to the WSL subnet is only half the move — the
// bridge itself has no authentication, so the checklist has to name the peer
// scope with the same subnet it just opened, or the user is walked into
// binding a reachable, unscoped CONNECT proxy.
func TestChecklist_NamesTheBridgeScopeWithTheSameSubnet(t *testing.T) {
	plan := testPlan(t)
	steps := plan.Checklist()
	var scopeStep string
	for _, s := range steps {
		if strings.Contains(s, "allow_from") {
			scopeStep = s
		}
	}
	if scopeStep == "" {
		t.Fatalf("no checklist step mentions egress_bridge.allow_from: %v", steps)
	}
	if !strings.Contains(scopeStep, plan.Subnet) {
		t.Errorf("scope step %q does not carry the plan subnet %q", scopeStep, plan.Subnet)
	}
}

func TestNewPlan_RejectsBadGateway(t *testing.T) {
	if _, ok := NewPlan("garbage", 20, 18080, "Ubuntu"); ok {
		t.Error("NewPlan should fail for a non-IPv4 gateway")
	}
}
