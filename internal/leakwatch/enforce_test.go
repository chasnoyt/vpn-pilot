package leakwatch

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	"singbox-watchdog/internal/config"
	"singbox-watchdog/internal/discover"
	"singbox-watchdog/internal/events"
	"singbox-watchdog/internal/winnet"
)

// Enforcement (leakwatch.enforce) is tested as a policy, not as a syscall:
// closing a socket is one call, while deciding whether closing is the right
// move is the part that can be wrong in ways nobody notices until traffic goes
// out the wrong way.

// evictingGuard is testGuard with enforcement on and the closer replaced by a
// recorder, so the policy runs without an elevated process or a real socket.
func evictingGuard(rows []winnet.TCPRow, alerts *[]events.ConfigFinding, closed *[]Socket, fail error) *Guard {
	g := testGuard(rows, alerts)
	g.enforce = true
	g.closeConn = func(local, remote netip.AddrPort) error {
		if fail != nil {
			return fail
		}
		if closed != nil {
			*closed = append(*closed, Socket{Local: local, Remote: remote})
		}
		return nil
	}
	return g
}

func TestEvict_OffUnlessEnabled(t *testing.T) {
	var alerts []events.ConfigFinding
	var closed []Socket
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	g := evictingGuard(rows, &alerts, &closed, nil)
	g.enforce = false // the default posture: report, never act

	g.sweep(testDoors, testSeats)

	if len(closed) != 0 {
		t.Fatalf("closed %d connection(s) with enforcement off, want none", len(closed))
	}
	if len(alerts) != 1 {
		t.Errorf("alerts = %+v, want the leak still reported", alerts)
	}
}

func TestEvict_ClosesEverySocketTheIntruderHolds(t *testing.T) {
	var alerts []events.ConfigFinding
	var closed []Socket
	rows := append(healthyRows(),
		estabRow(52000, 3167, pidChrome),
		estabRow(52001, 3167, pidChrome))
	g := evictingGuard(rows, &alerts, &closed, nil)

	g.sweep(testDoors, testSeats)

	if len(closed) != 2 {
		t.Fatalf("closed = %+v, want both of the intruder's connections", closed)
	}
	for _, c := range closed {
		if c.Remote != loopback(3167) {
			t.Errorf("closed %v: the remote end must be the door, never the listener's own row", c)
		}
		if c.Local == loopback(3167) {
			t.Errorf("closed %v: that is the underlay's side of the pair", c)
		}
	}
}

// sing-box dialling its upstream is the supervised path. It never reaches the
// intruder list, so enforcement must not see it either -- a regression here
// would have the pilot cutting its own egress.
func TestEvict_LeavesThePilotsOwnUpstreamAlone(t *testing.T) {
	var closed []Socket
	g := evictingGuard(healthyRows(), nil, &closed, nil)

	g.sweep(testDoors, testSeats)

	if len(closed) != 0 {
		t.Fatalf("closed %+v, want nothing: those are sing-box's own dials", closed)
	}
}

func TestEvict_NeverTouchesAKnownBypass(t *testing.T) {
	var closed []Socket
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	g := evictingGuard(rows, nil, &closed, nil)
	g.known = map[string]string{"chrome": "allowed for this test"}

	g.sweep(testDoors, testSeats)

	if len(closed) != 0 {
		t.Fatalf("closed %+v, want nothing: a declared bypass is a decision, not a leak", closed)
	}
}

// The system proxy is the independent signal. While it still publishes a port
// outside the pilot, the client re-dials the instant its socket dies, so
// closing would produce churn and hide the setting that actually needs fixing.
func TestEvict_RefusesWhileTheSystemProxyPublishesADoor(t *testing.T) {
	var alerts []events.ConfigFinding
	var closed []Socket
	var logs []string
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	g := evictingGuard(rows, &alerts, &closed, nil)
	g.log = func(level, msg string) { logs = append(logs, level+" "+msg) }
	g.sysProxy = func() (discover.WinINETProxy, bool) {
		return discover.WinINETProxy{Enable: true, Server: "127.0.0.1:3167"}, true
	}

	g.sweep(testDoors, testSeats)

	if len(closed) != 0 {
		t.Fatalf("closed %+v, want nothing while the proxy setting still teaches the bypass", closed)
	}
	var said bool
	for _, l := range logs {
		if strings.Contains(l, "not evicting") && strings.Contains(l, "system proxy") {
			said = true
		}
	}
	if !said {
		t.Errorf("logs = %v, want one line explaining why nothing was evicted", logs)
	}
}

// An unreadable proxy setting must hold enforcement back just like a hostile
// one. The churn guard exists because a client re-dials whatever the setting
// tells it to; when we cannot read that setting, we cannot know the eviction
// would stick, and fighting an application blind is the failure mode the guard
// was added to prevent.
func TestEvict_RequiresAllProxiesAtPilot(t *testing.T) {
	for _, server := range []string{
		"proxy.example:3067",
		"http=localhost:3067;https=localhost:3167",
		"http=localhost:3067;https=proxy.example:3067",
	} {
		var closed []Socket
		g := evictingGuard(append(healthyRows(), estabRow(52000, 3167, pidChrome)), nil, &closed, nil)
		g.sysProxy = func() (discover.WinINETProxy, bool) {
			return discover.WinINETProxy{Enable: true, Server: server}, true
		}
		g.sweep(testDoors, testSeats)
		if len(closed) != 0 {
			t.Errorf("evicted a connection with system proxy %q outside the pilot", server)
		}
	}
}

func TestEvict_RefusesWhileTheSystemProxyIsUnreadable(t *testing.T) {
	var alerts []events.ConfigFinding
	var closed []Socket
	var logs []string
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	g := evictingGuard(rows, &alerts, &closed, nil)
	g.log = func(level, msg string) { logs = append(logs, level+" "+msg) }
	g.sysProxy = func() (discover.WinINETProxy, bool) {
		return discover.WinINETProxy{}, false // registry read failed
	}

	g.sweep(testDoors, testSeats)

	if len(closed) != 0 {
		t.Fatalf("closed %+v, want nothing while the proxy setting is unknown", closed)
	}
	var said bool
	for _, l := range logs {
		if strings.Contains(l, "not evicting") && strings.Contains(l, "could not be read") {
			said = true
		}
	}
	if !said {
		t.Errorf("logs = %v, want a line naming the unreadable setting as the reason", logs)
	}
}

func TestEvict_RateLimitedToOneRoundPerCooldown(t *testing.T) {
	var closed []Socket
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	g := evictingGuard(rows, nil, &closed, nil)
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	g.sweep(testDoors, testSeats)
	if len(closed) != 1 {
		t.Fatalf("first sweep closed %d, want 1", len(closed))
	}
	for i := 0; i < 3; i++ {
		now = now.Add(watchInterval)
		g.sweep(testDoors, testSeats)
	}
	if len(closed) != 1 {
		t.Fatalf("closed %d within the cooldown, want the first round only", len(closed))
	}

	now = now.Add(evictCooldown)
	g.sweep(testDoors, testSeats)
	if len(closed) != 2 {
		t.Fatalf("closed %d after the cooldown, want a second round", len(closed))
	}
}

// A client that keeps coming back is configured to use that port. Closing it
// forever would be a fight the pilot cannot win; saying so once is the useful
// outcome.
func TestEvict_StopsAndReportsAfterTheCap(t *testing.T) {
	var alerts []events.ConfigFinding
	var closed []Socket
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	g := evictingGuard(rows, &alerts, &closed, nil)
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	for i := 0; i < evictAttemptCap+2; i++ {
		g.sweep(testDoors, testSeats)
		now = now.Add(evictCooldown)
	}

	if len(closed) != evictAttemptCap {
		t.Fatalf("closed %d round(s), want the cap of %d", len(closed), evictAttemptCap)
	}
	var gaveUp *events.ConfigFinding
	for i := range alerts {
		if strings.HasPrefix(alerts[i].Field, evictFieldPrefix) {
			gaveUp = &alerts[i]
		}
	}
	if gaveUp == nil {
		t.Fatalf("alerts = %+v, want a finding on the eviction field once enforcement stopped", alerts)
	}
	if gaveUp.Level != events.SevError {
		t.Errorf("give-up level = %v, want SevError", gaveUp.Level)
	}
	if gaveUp.Field == IntruderField(3167, "chrome.exe", pidChrome) {
		t.Error("the give-up finding must not overwrite the leak finding: different facts, different fixes")
	}
}

// Without elevation the close silently does nothing, so retrying is pointless
// and the user needs to hear the real reason once.
func TestEvict_ElevationFailureStopsAndNamesIt(t *testing.T) {
	var alerts []events.ConfigFinding
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	calls := 0
	g := testGuard(rows, &alerts)
	g.enforce = true
	g.closeConn = func(netip.AddrPort, netip.AddrPort) error {
		calls++
		return winnet.ErrCloseNeedsElevation
	}
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	for i := 0; i < 3; i++ {
		g.sweep(testDoors, testSeats)
		now = now.Add(evictCooldown)
	}

	if calls != 1 {
		t.Fatalf("closeConn called %d times, want 1: an unelevated pilot cannot close anything", calls)
	}
	var found bool
	for _, a := range alerts {
		if strings.HasPrefix(a.Field, evictFieldPrefix) && strings.Contains(a.Message, "elevated") {
			found = true
		}
	}
	if !found {
		t.Errorf("alerts = %+v, want a finding naming elevation as the blocker", alerts)
	}
}

// A process that leaves takes its history with it: a later return is a new
// situation, not a continuation of a cap it never earned.
func TestEvict_ForgetsAProcessThatLeavesTheDoor(t *testing.T) {
	var closed []Socket
	leaking := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	rows := leaking
	g := evictingGuard(nil, nil, &closed, nil)
	g.tcpTable = func(winnet.TCPTableClass) ([]winnet.TCPRow, error) { return rows, nil }
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	g.sweep(testDoors, testSeats)
	if len(closed) != 1 {
		t.Fatalf("closed = %d, want the first round", len(closed))
	}

	rows = healthyRows()
	now = now.Add(watchInterval)
	g.sweep(testDoors, testSeats)

	rows = leaking
	now = now.Add(watchInterval) // still inside evictCooldown
	g.sweep(testDoors, testSeats)

	if len(closed) != 2 {
		t.Fatalf("closed = %d, want a fresh round after the process came back", len(closed))
	}
}

// A clear must be addressed like the raise was. The UI keys alerts by
// Field+Client and door findings are raised with the door's client, so a
// clear that drops the Client matches nothing there and the finding outlives
// its cause (2026-09-27: an evict finding sat in Actions needed for 14 hours
// after the socket was gone and the clear had been sent).
func TestSweep_ClearCarriesTheClientTheFindingWasRaisedWith(t *testing.T) {
	var alerts []events.ConfigFinding
	leaking := append(healthyRows(), estabRow(52000, 3167, pidChrome))
	rows := leaking
	g := testGuard(nil, &alerts)
	g.tcpTable = func(winnet.TCPTableClass) ([]winnet.TCPRow, error) { return rows, nil }
	g.enforce = true
	g.closeConn = func(netip.AddrPort, netip.AddrPort) error { return winnet.ErrCloseNeedsElevation }
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }

	// One sweep raises both door findings: the leak itself and the evict
	// give-up, both on the door's client.
	g.sweep(testDoors, testSeats)

	raised := map[string]string{}
	for _, a := range alerts {
		if a.Level >= events.SevWarn {
			raised[a.Field] = a.Client
		}
	}
	if len(raised) != 2 {
		t.Fatalf("alerts = %+v, want a leak finding and an evict finding", alerts)
	}
	for field, client := range raised {
		if client != "karing" {
			t.Fatalf("finding %s raised with Client %q, want the door's client", field, client)
		}
	}

	alerts = nil
	rows = healthyRows()
	now = now.Add(watchInterval)
	g.sweep(testDoors, testSeats)

	cleared := map[string]string{}
	for _, a := range alerts {
		if a.Level < events.SevWarn {
			cleared[a.Field] = a.Client
		}
	}
	for field := range raised {
		client, ok := cleared[field]
		if !ok {
			t.Errorf("no clear for %s; alerts = %+v", field, alerts)
			continue
		}
		if client != "karing" {
			t.Errorf("clear for %s carries Client %q, want %q: the consumer keys alerts by Field+Client", field, client, "karing")
		}
	}
}

func TestReconfigureMovesSharedDoorFindingsToTheActiveClient(t *testing.T) {
	on, off := true, false
	cfg := &config.Config{
		Clients: map[string]config.ClientSpec{
			"old":    {Type: config.TypeProxy, Port: 3167},
			"new":    {Type: config.TypeProxy, Port: 3167},
			"native": {Type: config.TypeProxy, Port: 3066},
		},
		Profiles:  map[string][]string{"home": {"old"}, "travel": {"new"}},
		LeakWatch: config.LeakWatch{Enforce: &on, DesktopNotifications: &off},
	}
	var alerts []events.ConfigFinding
	rows := append(healthyRows(), estabRow(52000, 3167, pidChrome), estabRow(52001, 3066, pidChrome))
	g := testGuard(rows, &alerts)
	g.closeConn = func(_, remote netip.AddrPort) error {
		if remote.Port() == 3167 {
			return winnet.ErrCloseNeedsElevation
		}
		return nil
	}
	now := time.Unix(1_700_000_000, 0)
	g.nowFn = func() time.Time { return now }
	base := IntruderField(3167, "chrome.exe", pidChrome)
	evict := EvictionField(3167, "chrome.exe", pidChrome)
	native := IntruderField(3066, "chrome.exe", pidChrome)
	home := WatchConfigFor(cfg, "home")
	g.Reconfigure(home)
	g.sweep(home.Doors, home.Seats)
	if g.clientOf[base] != "old" || g.clientOf[evict] != "old" || g.clientOf[native] != "native" {
		t.Fatalf("wrong initial attribution: %v", g.clientOf)
	}
	track, budget := g.tracks[native], g.evictions[native]
	alerts = nil

	travel := WatchConfigFor(cfg, "travel")
	g.Reconfigure(travel)
	if len(alerts) != 2 {
		t.Fatalf("switch emitted %+v, want only the two old-client clears", alerts)
	}
	cleared := make(map[string]bool)
	for _, f := range alerts {
		if f.Client != "old" || f.Level >= events.SevWarn {
			t.Fatalf("wrong old-client clear: %+v", f)
		}
		cleared[f.Field] = true
	}
	if !cleared[base] || !cleared[evict] {
		t.Fatalf("cleared %v, want %s and %s", cleared, base, evict)
	}
	alerts = nil
	now = now.Add(watchInterval)
	g.sweep(travel.Doors, travel.Seats)
	if len(alerts) != 2 || g.clientOf[base] != "new" || g.clientOf[evict] != "new" {
		t.Fatalf("shared door findings did not move to new client: %+v", alerts)
	}
	if g.tracks[native] != track || g.evictions[native] != budget || track.sweeps != 2 || budget.attempts != 1 {
		t.Fatal("switch reset the unaffected native client's escalation or eviction budget")
	}
}

func TestEnforceEnabled_UnsetMeansOff(t *testing.T) {
	if (config.LeakWatch{}).EnforceEnabled() {
		t.Error("unset leakwatch.enforce must mean off")
	}
	on := true
	if !(config.LeakWatch{Enforce: &on}).EnforceEnabled() {
		t.Error("enforce: true must enable enforcement")
	}
}
