package killswitch

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"singbox-watchdog/internal/config"
)

const tun = "198.51.100.5/30"

func ruleCfg(rules ...config.RouteRule) *config.Config {
	return &config.Config{
		SingBox: config.SingBox{ConfigMode: config.SingBoxConfigModeAuto},
		Routing: config.Routing{Rules: rules},
	}
}

func TestSettingsForConfig_CollectsMarkedNetworksOnly(t *testing.T) {
	cfg := ruleCfg(
		config.RouteRule{Match: config.RouteMatch{IPCidr: []string{"198.51.100.7/32", "192.0.2.10"}}, Outbound: "tag:exit", Killswitch: true},
		config.RouteRule{Match: config.RouteMatch{IPCidr: []string{"203.0.113.0/24"}}, Outbound: "tag:exit"},
		config.RouteRule{Match: config.RouteMatch{IPCidr: []string{"192.0.2.10/32", "2001:db8::1/128"}}, Outbound: "tag:exit", Killswitch: true},
	)
	s, err := SettingsForConfig(cfg, tun)
	if err != nil {
		t.Fatal(err)
	}
	want := Settings{
		Endpoints: []string{"192.0.2.10/32", "198.51.100.7/32"},
		LocalIP:   "0.0.0.0-198.51.100.3,198.51.100.8-255.255.255.255",
	}
	if !reflect.DeepEqual(s, want) {
		t.Fatalf("settings = %+v, want %+v", s, want)
	}
}

func TestSettingsForConfig_ManualModeAndUnmarkedAreEmpty(t *testing.T) {
	manual := ruleCfg(config.RouteRule{Match: config.RouteMatch{IPCidr: []string{"192.0.2.10/32"}}, Killswitch: true})
	manual.SingBox.ConfigMode = config.SingBoxConfigModeManual
	for name, cfg := range map[string]*config.Config{
		"nil":      nil,
		"manual":   manual,
		"unmarked": ruleCfg(config.RouteRule{Match: config.RouteMatch{IPCidr: []string{"192.0.2.10/32"}}}),
	} {
		s, err := SettingsForConfig(cfg, tun)
		if err != nil || len(s.Endpoints) != 0 || s.LocalIP != "" {
			t.Fatalf("%s: settings = %+v, err = %v, want empty", name, s, err)
		}
	}
}

func TestOutsideRanges(t *testing.T) {
	cases := map[string]string{
		"198.51.100.5/30":    "0.0.0.0-198.51.100.3,198.51.100.8-255.255.255.255",
		"203.0.113.64/26":    "0.0.0.0-203.0.113.63,203.0.113.128-255.255.255.255",
		"0.0.0.0/1":          "128.0.0.0-255.255.255.255",
		"255.255.255.252/30": "0.0.0.0-255.255.255.251",
	}
	for in, want := range cases {
		got, err := OutsideRanges(in)
		if err != nil || got != want {
			t.Fatalf("OutsideRanges(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "2001:db8::/64", "0.0.0.0/0", "not-a-cidr"} {
		if _, err := OutsideRanges(bad); err == nil {
			t.Fatalf("OutsideRanges(%q) accepted", bad)
		}
	}
}

func TestParseRule(t *testing.T) {
	r, ok := parseRule("v2.30|Action=Block|Active=TRUE|Dir=Out|RA4=192.0.2.10|RA4=198.51.100.7|LA4=0.0.0.0-198.51.100.3|Name=" + RuleName + "|Desc=x|")
	if !ok || !r.enforcing() || !reflect.DeepEqual(r.Remote, []string{"192.0.2.10", "198.51.100.7"}) || len(r.Local) != 1 {
		t.Fatalf("parseRule = %+v, %v", r, ok)
	}
	if _, ok := parseRule("v2.30|Action=Block|Name=" + RuleName + "-other|"); ok {
		t.Fatal("a rule with a longer name must not count as ours")
	}
}

// fakeHost records netsh calls and serves the policy store the calls produce.
type fakeHost struct {
	calls     []string
	installed []Installed
	failVerb  string
	logs      []string
}

func (h *fakeHost) guard() *Guard {
	return &Guard{
		logf: func(level, msg string) { h.logs = append(h.logs, level+": "+msg) },
		run: func(_ context.Context, args []string) (int, string, error) {
			h.calls = append(h.calls, strings.Join(args, " "))
			verb := args[2]
			if verb == h.failVerb {
				return 1, "The requested operation requires elevation (Run as administrator).", nil
			}
			switch verb {
			case "delete":
				if len(h.installed) == 0 {
					return 1, "No rules match the specified criteria.", nil
				}
				h.installed = nil
			case "add":
				h.installed = []Installed{storedProtect()}
			}
			return 0, "Ok.", nil
		},
		list: func() ([]Installed, error) { return append([]Installed(nil), h.installed...), nil },
	}
}

func (h *fakeHost) lastLog() string {
	if len(h.logs) == 0 {
		return ""
	}
	return h.logs[len(h.logs)-1]
}

var protect = Settings{
	Endpoints: []string{"192.0.2.10/32", "198.51.100.7/32"},
	LocalIP:   "0.0.0.0-198.51.100.3,198.51.100.8-255.255.255.255",
}

func TestApply_InstallsTheRuleWhenAbsent(t *testing.T) {
	h := &fakeHost{}
	h.guard().Apply(context.Background(), protect)
	if len(h.calls) != 1 || !strings.HasPrefix(h.calls[0], "advfirewall firewall add rule name="+RuleName+" dir=out action=block enable=yes profile=any protocol=any remoteip=192.0.2.10/32,198.51.100.7/32 localip=0.0.0.0-198.51.100.3,198.51.100.8-255.255.255.255 description=") {
		t.Fatalf("netsh calls = %q", h.calls)
	}
	if !strings.HasPrefix(h.lastLog(), "info: ") || !strings.Contains(h.lastLog(), "192.0.2.10/32,198.51.100.7/32") {
		t.Fatalf("last log = %q", h.lastLog())
	}
}

func TestApply_RewritesAnExistingRule(t *testing.T) {
	h := &fakeHost{installed: []Installed{{Action: "Block", Active: "TRUE", Dir: "Out", Remote: []string{"203.0.113.9"}}}}
	h.guard().Apply(context.Background(), protect)
	if len(h.calls) != 2 || !strings.HasPrefix(h.calls[0], "advfirewall firewall delete rule name="+RuleName) || !strings.Contains(h.calls[1], " add rule ") {
		t.Fatalf("netsh calls = %q", h.calls)
	}
}

func TestApply_RemovesTheRuleWhenTheConfigMarksNothing(t *testing.T) {
	h := &fakeHost{installed: []Installed{{Action: "Block", Active: "TRUE", Dir: "Out"}}}
	h.guard().Apply(context.Background(), Settings{})
	if len(h.calls) != 1 || !strings.Contains(h.calls[0], " delete rule name="+RuleName) || len(h.installed) != 0 {
		t.Fatalf("netsh calls = %q, installed = %+v", h.calls, h.installed)
	}

	quiet := &fakeHost{}
	quiet.guard().Apply(context.Background(), Settings{})
	if len(quiet.calls) != 0 || len(quiet.logs) != 0 {
		t.Fatalf("nothing to remove must cost no netsh call and no log line: calls %q, logs %q", quiet.calls, quiet.logs)
	}
}

func TestApply_FailedAddIsAnErrorWithTheNetworksAtRisk(t *testing.T) {
	h := &fakeHost{failVerb: "add"}
	h.guard().Apply(context.Background(), protect)
	last := h.lastLog()
	if !strings.HasPrefix(last, "error: ") || !strings.Contains(last, "192.0.2.10/32") || !strings.Contains(last, "requires elevation") {
		t.Fatalf("last log = %q", last)
	}
}

// Without a TUN block to exempt, a new rule would cut sing-box's own path
// too; the guard keeps whatever rule exists instead of touching it.
func TestApply_NoLocalRangeKeepsTheExistingRule(t *testing.T) {
	h := &fakeHost{installed: []Installed{{Action: "Block", Active: "TRUE", Dir: "Out"}}}
	h.guard().Apply(context.Background(), Settings{Endpoints: protect.Endpoints})
	if len(h.calls) != 0 || len(h.installed) != 1 || !strings.HasPrefix(h.lastLog(), "error: ") {
		t.Fatalf("calls %q, installed %+v, last log %q", h.calls, h.installed, h.lastLog())
	}
}

func TestApply_RejectsWrongNetworksOnReadback(t *testing.T) {
	h := &fakeHost{}
	g := h.guard()
	g.list = func() ([]Installed, error) {
		if len(h.calls) == 0 {
			return nil, nil
		}
		rule := storedProtect()
		rule.Remote = []string{"203.0.113.9"}
		return []Installed{rule}, nil
	}
	g.Apply(t.Context(), protect)
	if !strings.HasPrefix(h.lastLog(), "error: ") {
		t.Fatalf("wrong networks accepted: %s", h.lastLog())
	}
}

func TestApply_RuleThatDoesNotEnforceIsAnError(t *testing.T) {
	h := &fakeHost{}
	g := h.guard()
	run := g.run
	g.run = func(ctx context.Context, args []string) (int, string, error) {
		code, out, err := run(ctx, args)
		if args[2] == "add" {
			h.installed = []Installed{{Action: "Allow", Active: "TRUE", Dir: "Out"}}
		}
		return code, out, err
	}
	g.Apply(context.Background(), protect)
	if !strings.HasPrefix(h.lastLog(), "error: ") {
		t.Fatalf("last log = %q", h.lastLog())
	}
}

// The store form of the rule protect installs: netsh drops "/32" and keeps
// each local range as its own LA4 key.
func storedProtect() Installed {
	return Installed{Action: "Block", Active: "TRUE", Dir: "Out",
		Remote: []string{"198.51.100.7", "192.0.2.10"},
		Local:  []string{"0.0.0.0-198.51.100.3", "198.51.100.8-255.255.255.255"}}
}

// A rule that already matches costs no netsh call: a start-up rewrite once
// hung in netsh and logged a failure for a rule that was already right.
func TestApply_MatchingRuleIsLeftAlone(t *testing.T) {
	h := &fakeHost{installed: []Installed{storedProtect()}}
	h.guard().Apply(context.Background(), protect)
	if len(h.calls) != 0 || !strings.HasPrefix(h.lastLog(), "info: ") || !strings.Contains(h.lastLog(), "unchanged") {
		t.Fatalf("calls %q, last log %q", h.calls, h.lastLog())
	}
}

func TestApply_RewritesWhenAnythingDiffersOrNarrows(t *testing.T) {
	cases := map[string][]Installed{}
	narrowed := storedProtect()
	narrowed.Extra = []string{"IFType"}
	cases["narrowing condition"] = []Installed{narrowed}
	fewer := storedProtect()
	fewer.Remote = fewer.Remote[:1]
	cases["missing network"] = []Installed{fewer}
	tunToo := storedProtect()
	tunToo.Local = []string{"0.0.0.0-255.255.255.255"}
	cases["TUN not exempt"] = []Installed{tunToo}
	off := storedProtect()
	off.Active = "FALSE"
	cases["disabled"] = []Installed{off}
	odd := storedProtect()
	odd.Remote = []string{"LocalSubnet"}
	cases["unreadable address"] = []Installed{odd}
	cases["duplicate rules"] = []Installed{storedProtect(), storedProtect()}
	for name, installed := range cases {
		h := &fakeHost{installed: installed}
		h.guard().Apply(context.Background(), protect)
		if len(h.calls) != 2 || !strings.Contains(h.calls[0], " delete rule ") || !strings.Contains(h.calls[1], " add rule ") {
			t.Fatalf("%s: netsh calls = %q", name, h.calls)
		}
	}
}

func TestParseRule_CollectsNarrowingKeys(t *testing.T) {
	r, ok := parseRule("v2.30|Action=Block|Active=TRUE|Dir=Out|RA4=192.0.2.10|IFType=Wireless|App=C:\\x.exe|Name=" + RuleName + "|Desc=d|EmbedCtxt=g|")
	if !ok || !reflect.DeepEqual(r.Extra, []string{"IFType", "App"}) {
		t.Fatalf("parseRule = %+v, %v", r, ok)
	}
}

func TestSameRanges_ReadsEveryNetshForm(t *testing.T) {
	if !sameRanges([]string{"192.0.2.10", "198.51.100.0-198.51.100.255"}, []string{"198.51.100.0/24", "192.0.2.10/32"}) {
		t.Fatal("store and config forms of the same networks must match")
	}
	if sameRanges([]string{"192.0.2.10"}, []string{"192.0.2.0/24"}) {
		t.Fatal("a host is not its /24")
	}
	if sameRanges(nil, nil) {
		t.Fatal("two empty lists must not count as a match")
	}
}

func TestPrintableASCII_DropsMojibake(t *testing.T) {
	if got := printableASCII("  Ok.\r\n\r\n"); got != "Ok." {
		t.Fatalf("got %q", got)
	}
	if got := printableASCII("Рас"); got != "" {
		t.Fatalf("non-ASCII output must be dropped, got %q", got)
	}
}
